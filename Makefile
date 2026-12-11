CC ?= cc
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Wpedantic

.PHONY: all check clean
all: classical_cipher des_cipher

classical_cipher: classical_cipher.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $< $(LDFLAGS) -o $@

des_cipher: des_cipher.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $< $(LDFLAGS) -o $@

check: all
	./classical_cipher letters | grep -F 'Az-Zz 09! -> Dc-Cc 09!'
	./classical_cipher column | grep -F 'EVLNACDTESEAROFODEECWIREE -> WEAREDISCOVEREDFLEEATONCE'
	./classical_cipher vig | grep -F 'ATTACKATDAWN -> LXFOPVEFRNHR -> ATTACKATDAWN'
	test "$$(./des_cipher key | grep -Fc '[通过]')" -eq 2

clean:
	rm -f classical_cipher des_cipher
