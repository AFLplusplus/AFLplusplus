/*
   american fuzzy lop++ - automatic state detection
   ------------------------------------------------

   Copyright 2019-2026 AFLplusplus Project. All rights reserved.

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at:

     https://www.apache.org/licenses/LICENSE-2.0

   SPDX-License-Identifier: Apache-2.0

   AFL_LLVM_AUTOSTATE: find variables that look like the state of a state
   machine and report their value to the runtime after every store.

   A global or struct field is a state variable if the source file compares it
   to at least AFL_AUTOSTATE_MIN_CONSTS different constants (switch cases count)
   and it is not wider than AFL_AUTOSTATE_MAX_WIDTH bits. Only stores in the
   same source file are reported. The slot is a hash of the variable name, or of
   the struct name and field index, so it is the same in all source files.

 */

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include <algorithm>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "llvm/Passes/PassBuilder.h"
#if defined(__has_include) && __has_include("llvm/Plugins/PassPlugin.h")
  #include "llvm/Plugins/PassPlugin.h"
#else
  #include "llvm/Passes/PassPlugin.h"
#endif
#include "llvm/IR/PassManager.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/Analysis/ValueTracking.h"
#include "llvm/IR/DataLayout.h"
#include "llvm/Passes/OptimizationLevel.h"
#include "llvm/Support/raw_ostream.h"

#include "afl-llvm-common.h"

using namespace llvm;

#define AUTOSTATE_SLOTS 256U

namespace {

class AFLAutoState : public PassInfoMixin<AFLAutoState> {

 public:
  AFLAutoState() {

    initInstrumentList();

  }

  PreservedAnalyses run(Module &M, ModuleAnalysisManager &MAM);

 private:
  bool keyOf(Value *ptr, Type *accessTy, std::string &key, unsigned &width);
  void collect(Function &F);
  static uint32_t slotOf(const std::string &key);

  std::map<std::string, std::set<uint64_t>> consts;
  std::map<std::string, std::set<uint64_t>> stored;
  std::map<std::string, uint64_t>           masks;
  std::map<std::string, std::string>        bases;
  std::map<std::string, unsigned>           widths;
  const DataLayout                         *dl = nullptr;
  unsigned                                  min_consts = 3;
  unsigned                                  min_stores = 0;
  unsigned                                  max_width = 32;

};

}  // namespace

/* Get a name for the global or struct field that ptr refers to. Everything else
   is ignored. */

bool AFLAutoState::keyOf(Value *ptr, Type *accessTy, std::string &key,
                         unsigned &width) {

  if (!accessTy || !accessTy->isIntegerTy()) { return false; }
  width = accessTy->getIntegerBitWidth();

  Value *field = ptr;

  while (auto *BC = dyn_cast<BitCastOperator>(field)) {

    field = BC->getOperand(0);

  }

  if (auto *GEP = dyn_cast<GetElementPtrInst>(field)) {

    Type *ST = GEP->getSourceElementType();

    if (ST->isStructTy() && cast<StructType>(ST)->hasName() &&
        GEP->getNumIndices() >= 2) {

      if (auto *last = dyn_cast<ConstantInt>(
              GEP->getOperand(GEP->getNumOperands() - 1))) {

        key = "f:" + cast<StructType>(ST)->getName().str() + ":" +
              std::to_string(last->getZExtValue());
        return true;

      }

    }

  }

  /* Not a GEP to a struct field, use the global and the byte offset. The first
     field of a global struct ends up here as well. */

  Value *raw = ptr->stripPointerCasts();
  APInt  off(dl->getIndexTypeSizeInBits(raw->getType()), 0);
  Value *base = raw->stripAndAccumulateConstantOffsets(*dl, off, true);

  if (auto *GV = dyn_cast<GlobalVariable>(base)) {

    if (GV->isConstant()) { return false; }
#if LLVM_VERSION_MAJOR >= 18
    if (GV->getName().starts_with("__afl") ||
        GV->getName().starts_with("llvm.")) {

#else
    if (GV->getName().startswith("__afl") ||
        GV->getName().startswith("llvm.")) {

#endif
      return false;

    }

    key = "g:" + GV->getName().str() + "+" + std::to_string(off.getZExtValue());
    return true;

  }

  return false;

}

uint32_t AFLAutoState::slotOf(const std::string &key) {

  uint32_t h = 0x811c9dc5U;

  for (char c : key) {

    h ^= (uint8_t)c;
    h *= 0x01000193U;

  }

  return h % AUTOSTATE_SLOTS;

}

/* Collect the constants that a loaded value is compared to, also through
   casts, shifts, ORs and PHIs. */

static void walkConsts(Value *root, std::set<uint64_t> &out) {

  std::set<Value *>    seen;
  std::vector<Value *> work;

  seen.insert(root);
  work.push_back(root);

  while (!work.empty()) {

    Value *cur = work.back();
    work.pop_back();
    if (seen.size() > 64) { break; }

    for (auto *U : cur->users()) {

      if (auto *IC = dyn_cast<ICmpInst>(U)) {

        for (unsigned o = 0; o < 2; ++o) {

          if (auto *CI = dyn_cast<ConstantInt>(IC->getOperand(o))) {

            out.insert(CI->getZExtValue());

          }

        }

        continue;

      }

      if (auto *SW = dyn_cast<SwitchInst>(U)) {

        for (auto Case : SW->cases()) {

          out.insert(Case.getCaseValue()->getZExtValue());

        }

        continue;

      }

      bool pass_through = isa<TruncInst>(U) || isa<ZExtInst>(U) ||
                          isa<SExtInst>(U) || isa<PHINode>(U);

      if (auto *BO = dyn_cast<BinaryOperator>(U)) {

        switch (BO->getOpcode()) {

          case Instruction::LShr:
          case Instruction::AShr:
          case Instruction::Shl:
          case Instruction::Or:
            pass_through = true;
            break;
          default:
            break;

        }

      }

      if (pass_through && !seen.count(U)) {

        seen.insert(U);
        work.push_back(U);

      }

    }

  }

}

struct BitRange {

  int shift;
  int top;

};

static uint64_t maskOf(const BitRange &range) {

  int from = std::max(range.shift, 0);
  if (range.top <= from) { return 0; }

  uint64_t upto = range.top >= 64 ? ~0ULL : (1ULL << range.top) - 1;
  return upto & (~0ULL << from);

}

/* Several bitfields can share one storage unit, so a state variable is
   identified by struct, field and mask. */

void AFLAutoState::collect(Function &F) {

  for (auto &BB : F) {

    for (auto &I : BB) {

      if (auto *SI = dyn_cast<StoreInst>(&I)) {

        std::string skey;
        unsigned    swidth = 0;

        if (keyOf(SI->getPointerOperand(), SI->getValueOperand()->getType(),
                  skey, swidth)) {

          if (auto *CI = dyn_cast<ConstantInt>(SI->getValueOperand())) {

            stored[skey].insert(CI->getZExtValue());

          }

        }

        continue;

      }

      auto *LD = dyn_cast<LoadInst>(&I);
      if (!LD) { continue; }

      std::string base;
      unsigned    width = 0;
      if (!keyOf(LD->getPointerOperand(), LD->getType(), base, width)) {

        continue;

      }

      /* Find the bitfields in this load, either by the mask of an AND or by the
         bits that are left after shifts and truncations. */

      std::map<Value *, BitRange>               seen;
      std::vector<Value *>                      work;
      std::vector<std::pair<Value *, uint64_t>> fields;

      if (width > 64) { continue; }
      seen[LD] = {0, (int)width};
      work.push_back(LD);

      while (!work.empty()) {

        Value *cur = work.back();
        work.pop_back();
        if (seen.size() > 64) { break; }

        const BitRange range = seen[cur];
        const uint64_t cut = maskOf(range);
        bool           compared = false;

        for (auto *U : cur->users()) {

          auto *BO = dyn_cast<BinaryOperator>(U);

          if (BO && BO->getOpcode() == Instruction::And) {

            for (unsigned o = 0; o < 2; ++o) {

              if (auto *CI = dyn_cast<ConstantInt>(BO->getOperand(o))) {

                uint64_t mask = CI->getZExtValue();
                mask = range.shift >= 0 ? mask << range.shift
                                        : mask >> -range.shift;
                if (mask & cut) { fields.push_back({BO, mask & cut}); }

              }

            }

            continue;

          }

          if (isa<ICmpInst>(U) || isa<SwitchInst>(U)) {

            compared = true;
            continue;

          }

          BitRange next = range;
          bool     pass_through =
              isa<ZExtInst>(U) || isa<SExtInst>(U) || isa<PHINode>(U);

          if (isa<TruncInst>(U)) {

            next.top = std::min(
                next.top, next.shift + (int)U->getType()->getIntegerBitWidth());
            pass_through = true;

          }

          if (BO && BO->getOperand(0) == cur && BO->isShift()) {

            auto *CI = dyn_cast<ConstantInt>(BO->getOperand(1));
            int   bits = (int)BO->getType()->getIntegerBitWidth();

            if (CI && CI->getZExtValue() < (uint64_t)bits) {

              int amount = (int)CI->getZExtValue();

              if (BO->getOpcode() == Instruction::Shl) {

                next.shift -= amount;
                next.top = std::min(next.top, next.shift + bits);

              } else {

                next.shift += amount;

              }

              pass_through = next.shift > -64 && next.shift < 64;

            }

          }

          if (pass_through && !seen.count(U)) {

            seen[U] = next;
            work.push_back(U);

          }

        }

        if (compared && cut && cut != maskOf({0, (int)width})) {

          fields.push_back({cur, cut});

        }

      }

      if (fields.empty()) {

        // not a bitfield
        if (width > max_width) { continue; }
        std::string key = base + ":m0";
        widths[key] = width;
        bases[key] = base;
        masks[key] = 0;
        walkConsts(LD, consts[key]);
        continue;

      }

      for (auto &f : fields) {

        unsigned bits = __builtin_popcountll(f.second);
        if (!bits || bits > max_width) { continue; }

        char buf[32];
        snprintf(buf, sizeof(buf), ":m%llx", (unsigned long long)f.second);
        std::string key = base + buf;

        widths[key] = bits;
        bases[key] = base;
        masks[key] = f.second;
        walkConsts(f.first, consts[key]);

      }

    }

  }

}

PreservedAnalyses AFLAutoState::run(Module &M, ModuleAnalysisManager &MAM) {

  (void)MAM;

  if ((!isatty(2) && !getenv("AFL_DEBUG")) || getenv("AFL_QUIET")) {

    be_quiet = 1;

  }

  if (char *e = getenv("AFL_AUTOSTATE_MIN_CONSTS")) {

    int v = atoi(e);
    if (v >= 2) { min_consts = (unsigned)v; }

  }

  if (char *e = getenv("AFL_AUTOSTATE_MIN_STORES")) {

    int v = atoi(e);
    if (v >= 0) { min_stores = (unsigned)v; }

  }

  if (char *e = getenv("AFL_AUTOSTATE_MAX_WIDTH")) {

    int v = atoi(e);
    if (v >= 1) { max_width = (unsigned)v; }

  }

  /* Comma separated list of substrings, only source files whose path contains
     one of them are looked at. */

  if (char *scope = getenv("AFL_AUTOSTATE_SCOPE")) {

    std::string src = M.getSourceFileName();
    std::string want(scope);
    bool        hit = false;
    size_t      pos = 0;

    while (pos <= want.size()) {

      size_t      next = want.find(',', pos);
      std::string one = want.substr(
          pos, next == std::string::npos ? std::string::npos : next - pos);

      if (!one.empty() && src.find(one) != std::string::npos) {

        hit = true;
        break;

      }

      if (next == std::string::npos) { break; }
      pos = next + 1;

    }

    if (!hit) { return PreservedAnalyses::all(); }

  }

  dl = &M.getDataLayout();

  LLVMContext   &C = M.getContext();
  Type          *VoidTy = Type::getVoidTy(C);
  IntegerType   *Int32Ty = IntegerType::getInt32Ty(C);
  FunctionType  *FT = FunctionType::get(VoidTy, {Int32Ty, Int32Ty}, false);
  FunctionCallee Set = M.getOrInsertFunction("afl_autostate_set", FT);

  for (auto &F : M) {

    if (F.isDeclaration() || !isInInstrumentList(&F, MNAME)) { continue; }
    collect(F);

  }

  std::set<std::string> chosen;

  /* AFL_AUTOSTATE_MIN_STORES weeds out counters, hash contexts etc. where the
     stored values are computed and not constants. */

  for (auto &kv : consts) {

    if (kv.second.size() < min_consts) { continue; }
    if (min_stores && stored[bases[kv.first]].size() < min_stores) { continue; }
    chosen.insert(kv.first);

  }

  std::map<std::string, std::vector<std::string>> by_base;

  for (auto &k : chosen) {

    by_base[bases[k]].push_back(k);

  }

  if (chosen.empty()) {

    if (!be_quiet && getenv("AFL_DEBUG")) {

      fprintf(stderr, "autostate: no state variables found in this module\n");

    }

    return PreservedAnalyses::all();

  }

  unsigned stores = 0;

  for (auto &F : M) {

    if (F.isDeclaration() || !isInInstrumentList(&F, MNAME)) { continue; }

    std::vector<StoreInst *> todo;

    for (auto &BB : F) {

      for (auto &I : BB) {

        auto *SI = dyn_cast<StoreInst>(&I);
        if (!SI) { continue; }
        std::string base;
        unsigned    width = 0;
        if (!keyOf(SI->getPointerOperand(), SI->getValueOperand()->getType(),
                   base, width)) {

          continue;

        }

        if (!SI->getValueOperand()->getType()->isIntegerTy()) { continue; }
        if (!by_base.count(base)) { continue; }
        todo.push_back(SI);

      }

    }

    for (auto *SI : todo) {

      std::string base;
      unsigned    width = 0;
      keyOf(SI->getPointerOperand(), SI->getValueOperand()->getType(), base,
            width);

      IRBuilder<> IRB(SI->getNextNode());

      /* A bitfield store writes the whole storage unit, so extract the value of
         each field. */

      for (auto &key : by_base[base]) {

        Value *V = SI->getValueOperand();
        Type  *VT = V->getType();

        if (masks[key]) {

          unsigned bits = VT->getIntegerBitWidth();
          uint64_t mask = masks[key];
          if (bits < 64) { mask &= (1ULL << bits) - 1; }
          if (!mask) { continue; }

          V = IRB.CreateAnd(V, ConstantInt::get(VT, mask));
          V = IRB.CreateLShr(V, ConstantInt::get(VT, __builtin_ctzll(mask)));

        }

        if (V->getType() != Int32Ty) { V = IRB.CreateZExtOrTrunc(V, Int32Ty); }

        IRB.CreateCall(Set, {ConstantInt::get(Int32Ty, slotOf(key)), V});
        ++stores;

      }

    }

  }

  if (!be_quiet || getenv("AFL_AUTOSTATE_VERBOSE")) {

    fprintf(stderr, "autostate: %u state variables, %u stores instrumented\n",
            (unsigned)chosen.size(), stores);

    if (getenv("AFL_DEBUG") || getenv("AFL_AUTOSTATE_VERBOSE")) {

      for (auto &k : chosen) {

        fprintf(stderr, "    %-52s %u consts, %u stored, mask %#llx, slot %u\n",
                k.c_str(), (unsigned)consts[k].size(),
                (unsigned)stored[bases[k]].size(),
                (unsigned long long)(masks.count(k) ? masks[k] : 0), slotOf(k));

      }

    }

  }

  return PreservedAnalyses::none();

}

extern "C" ::llvm::PassPluginLibraryInfo LLVM_ATTRIBUTE_WEAK
llvmGetPassPluginInfo() {

  return {LLVM_PLUGIN_API_VERSION, "AFLAutoState", "v0.1", [](PassBuilder &PB) {

            // the optimizer removes the struct types from GEPs, so run first
            PB.registerPipelineStartEPCallback(
                [](ModulePassManager &MPM, OptimizationLevel OL) {

                  MPM.addPass(AFLAutoState());

                });

          }};

}

