#
# describe_state_template - report operation counts to afl-fuzz
#
# SO_CC and not CC, afl-fuzz can not load an instrumented library
#

CFLAGS ?= -Wall -Wextra
SO_CC ?= cc

all: describe_state_template.so

describe_state_template.so: describe_state_template.c
	$(SO_CC) $(CFLAGS) -D_FORTIFY_SOURCE=2 -O3 -fPIC -shared -g \
	    -I ../../include describe_state_template.c -o describe_state_template.so

clean:
	rm -f describe_state_template.so

.PHONY: all clean
