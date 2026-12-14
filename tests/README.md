## Tests of solsign ##

These tests run the whole program, as a user would, and check that everything it prints, and its exit status, are exactly as expected.  They need Linux or Mac OS X.

- `cargo test --release` runs all of the tests.  Without `--release` this works too, but takes longer.
- `cargo test --release -- seed-words size` runs only the tests whose names contain `seed-words` or `size`.

# Keys #

No keys are stored here.  Each run of the tests makes up new keys, which are different for every test, and writes whatever key files are needed to a temporary directory, which is deleted afterwards.  So case files refer to keys, and everything that depends on them, by name.

All of the keys of a run are computed from its seed, which is printed at the end.  If a test fails, then `cargo test --release -- --seed SEED` runs the tests with the same keys again.  To see the actual values instead of names, add `--show`, and the name of the test.

The exception is seed words, which are the same in every run: they are well known examples, and the addresses of their wallets were worked out independently of solsign.  **Never use these seed words for anything else.**  Anyone can take whatever is sent to their wallets.

# Case files #

Each file in `cases` is a test.  To add a test, add a file; nothing else needs to be changed.  For example:

```
# A partially signed transaction passed to the next signer
arguments: --no-prompt SECOND.json
--- transaction TRANSFER
signers: PAYER, SECOND
writable: DESTINATION
read only: SYSTEM_PROGRAM
instruction: SYSTEM_PROGRAM (PAYER, DESTINATION) 02 00 00 00 40 42 0f 00 00 00 00 00
signatures: PAYER, none
--- stdin
BASE64_OF_TRANSFER
--- status
0
--- stdout


  Enter Base64 encoded transaction:


  Transaction is complete:

BASE64_OF_TRANSFER_SIGNED_BY_PAYER_AND_SECOND

  Signature:

   SIGNATURE_OF_TRANSFER_BY_PAYER

--- stderr
...
```

Before the first section are comments, and any of these settings:

- `arguments: ...` are the arguments to solsign, separated by spaces.  `NAME.json`, in capitals, is a file with the key of that name.
- `output: redirected` sends stdout and stderr elsewhere than the terminal, in a test that has a session.
- `memory lock limit: BYTES` sets the limit on locked memory.
- `only on: linux` skips the test on any other operating system.

After that come sections, each of which begins with a line of `--- ` and its name.

**Sections that define values**

- `addresses`: lines of a name and an address, for addresses that are not made up, such as those of wallets.
- `transaction NAME`: a transaction, as described below.
- `bytes NAME`: anything else, such as an invalid transaction, as hexadecimal bytes, names of addresses, and names of transactions already defined.  `#` begins a comment.
- `key file FILENAME`: the contents of a key file that is not an ordinary one.

**Sections that say what to do**

- `stdin`: the input.  If there is a session but no stdin, then the input is what is typed at the terminal.
- `session`: what a user does at the terminal, as described below.  Without this, solsign is run without a terminal.

**Sections that say what to expect**

- `status`: the exit status, or `signal` and a number if solsign is ended by a signal.
- `stdout` and `stderr`: the output.
- `screen`: what is shown on the terminal, in a test that has a session.  This includes stdout and stderr, unless they are redirected.

# Transactions #

The lines of a transaction are these, of which only `signers` is required:

- `version: 0`.  Without this, it is a legacy transaction.
- `signers`, `read only signers`, `writable`, and `read only`: the names of the addresses of each kind.  The first signer is the fee payer.  Any name that is not defined elsewhere is a key that is made up, except that `SYSTEM_PROGRAM` is what it says.
- `blockhash: none` is for a recent blockhash that is all zeroes.  Otherwise, it is made up.
- `instruction: PROGRAM (ACCOUNTS) DATA`, once for each instruction.  Data is in the same form as `bytes`.
- `lookup table: TABLE (WRITABLE ENTRIES) (READ ONLY ENTRIES)`, once for each lookup table.
- `signatures`: for each signer in order, either `none`; the name of the key that signed; `NAME of OTHER`, for a signature that NAME made of the transaction OTHER, so is not valid here; or `garbage`.  Any at the end can be left out, and then they are left out of the transaction too.  Without this line, all are `none`.

An address in an instruction can also be given as its number in the list of addresses, counting from 0, which is how to refer to one from a lookup table.

# Names and other special text #

In `stdin`, `session`, and `key file`:

- `BASE64_OF_NAME` and `BASE58_OF_NAME` are the encoding of a transaction or of bytes.
- `PRIVATE_KEY_OF_NAME` and `PUBLIC_KEY_OF_NAME` are the halves of a key as in key files: decimal numbers separated by commas.
- `{BASE64_OF_NAME first 100}` is its first 100 characters.
- `{BASE64_OF_NAME wrap 64}` is split into lines of 64 characters.  Other text can be given to separate them with, as in `{BASE64_OF_NAME wrap 64 \r\n}`.
- `{PRIVATE_KEY_OF_NAME separate TEXT}` has TEXT instead of each comma.
- `{TEXT*COUNT}` is TEXT repeated.
- `\n`, `\r`, `\t`, `\\`, and `\xNN` are as in most programming languages.  `\c` at the end of a line means that the line does not end there.

In expected output:

- Addresses are replaced by their names.
- Transactions are replaced by `BASE64_OF_NAME_SIGNED_BY_SIGNER_AND_SIGNER`, listing whose signatures it has, or `BASE64_OF_NAME_UNSIGNED`.  One that was typed at the terminal is `BASE64_OF_NAME`.
- Signatures are replaced by `SIGNATURE_OF_NAME_BY_SIGNER`.
- solsign lists the public keys still needed in order of their values.  The tests check that, and then put them in order of their names.
- `*` stands for any text, for messages that differ between systems.

# Sessions #

Each line of a session is one of:

- `wait TEXT` waits for TEXT to be shown, after what was found by the `wait` before.  Always wait for a prompt before responding to it.
- `type TEXT` types TEXT and ENTER, and checks that the terminal shows what is typed.
- `secret TEXT` types TEXT and ENTER, and checks that the terminal does not show what is typed.
- `keys TEXT` is like `secret`, but without ENTER; `\x03` is Ctrl-C and `\x04` is Ctrl-D.
- `end` types Ctrl-D to end the input.
- `kill` kills solsign, and checks that what was typed is not left for another program to read.
- `protected` checks that other programs cannot read solsign's memory, that it is locked, and that core dumps are disabled.  It does nothing except on Linux.

# Recording expected output #

`cargo test --release -- --update NAME` changes the expected output in the tests whose names contain NAME to whatever solsign now prints.  This is the easy way to write a new test: write everything but what to expect, and then record that.  It is also the way to update tests after intentionally changing what solsign prints.

**Always read what was recorded**, with `git diff` for existing tests, since if solsign is wrong then the wrong output is what is recorded.  As a safeguard, every signature that solsign outputs is verified, in every test, no matter what output is expected.  Then run the test again, since with other keys it will fail if any value was recorded that has no name.

# Other tests #

There are three tests that are not in `cases`, because they run solsign thousands of times, with variations of the transaction named TRANSFER in some of the cases:

- `vary-truncated`: a transaction cut short at any point is never signed.
- `vary-changed`: no change to any one byte makes solsign crash, or sign anything other than exactly what was input.
- `vary-split`: a transaction can be split between two lines at any point.

# What is not tested #

That secrets are wiped from memory cannot be seen from outside of solsign.  Nor do these tests submit transactions to Solana.
