## solsign -- A utility for signing solana transactions off-line ##

# Introduction #

solsign is a small utility program that facilitates signing solana transactions off-line.  ***Off-line signing***
means using keys that are stored locally on the user's computer to sign transactions without connection to any
"wallet" software.

solsign reads complete solana transactions that have been encoded in Base64 format.  Base64 allows the binary data of
a solana transaction to be presented in only text characters suitable for copying and pasting into a terminal window.
solsign reads transactions, signs them, and then outputs the newly signed transaction (also in Base64 format), and
also outputs the signature of the transaction if the transaction is now completely signed.

solsign supports a few common workflows:

1. **Signing a single-signer transaction**: this is accomplished by passing the `--no-prompt` argument to solsign, along with the path to a key file.  solsign reads a transaction to sign from standard input, or a batch of several, then signs them and outputs the signed versions.

2. **Repeatedly signing single-signer transactions**: this is accomplished by passing the path to a key file to solsign on the command-line, **or** inputting the mnemonic and passphrase to solsign after it has started up.  After that, solsign will read transactions from standard input, sign them, and write the signatures to standard output, continuing to do so until the user ends the input.  Many transactions can be pasted in at once, as a batch, and are then signed together.  This would be useful for repeated off-line signing of many transactions using the same signing key.

3. **Performing a multi-signer operation**: in this use case, a single transaction requires the signatures of many parties.  The unsigned transaction is first passed through one instance of solsign providing one key to use to sign the transaction.  The resulting partially signed transaction can be sent to the next signer, who will use solsign similarly to provide their signature.  This can be repeated numerous times until the transaction has been completely signed by all parties, at which point solsign will print out the completely signed transaction as well as its signature.

# A Note About Security #

solsign reads keypairs used for signing transactions, but does not output any sensitive information, including any aspect of private keys, nor does it write to any place other than the standard output, the standard error, and the terminal.  What it writes is freely shareable information: the contents of transactions, encoded transactions as they would be sent over the network to solana validators for execution, and the signatures of those transactions, which are also used as transaction ids by the solana network.  solsign makes no network connections.

solsign also protects the secrets that it has to hold in memory:

- Mnemonic seed words, passphrases, and the contents of key files are wiped from memory once the keys have been derived from them.  The keys themselves, and the challenge password, have to be kept for as long as solsign is running.
- On Linux and Mac OS X, solsign does not write its memory to a file if it crashes.
- On Linux, solsign prevents its memory from being read by other programs of the same user, and from being swapped to disk.  The latter needs a limit on locked memory (`ulimit -l`) of at least 8192; solsign prints a warning if the limit is lower.

**No program can protect your keys on a computer that is not itself secure.**  solsign cannot protect against software that records what you type, against anyone with administrator access, or against hibernation, which writes all memory to disk.  Wiping memory also cannot be guaranteed to remove every trace.  The best protection is to run solsign on a computer that is never connected to a network, as described below, with an encrypted disk.

After solsign has started up, the user can delete any key files used as input since solsign only reads them on start-up.  Please be careful, never delete the last copy of your keys!

The whole point of solsign is to sign transactions with maximum security -- locally on a user's computer, possibly with no connection to the internet whatsoever, and copying only transactions and signatures in and out.

solsign could be used with a very secure signing strategy such as copying Base64 encoded transactions to a USB drive, taking that USB drive to a completely airgapped computer, signing them there using solsign, and then copying the signed transactions back to the internet-connected computer that will submit them to the network using the same USB drive.  In this way, keys can live completely on an airgapped computer, but arbitrary transactions can still be signed and submitted to the network.

# Installing solsign #

You should build solsign from source.  To do so, first install the rust compiler if you have not done so already; instructions are here: https://www.rust-lang.org/tools/install

Next, clone the solsign source:

`git clone https://github.com/bji/solsign.git`

Finally, build and install it:

`cargo install --path .`


To run the tests of solsign, use `cargo test --release`.  See [tests/README.md](tests/README.md) for more about them.

# Using solsign #

`solsign --help` will show brief help text describing its usage.

Pass the `--no-prompt` command line option to cause solsign to skip the "reading keys from standard input" step and to exit after a single batch of transactions has been read in and processed.

Options can be given in any position.  All arguments besides `--help` and `--no-prompt` are paths to key files which will be read in and used to sign transactions.

After starting up, unless `--no-prompt` was specified, solsign will prompt for any additional keys that the user would like to supply for signing.  These are supplied as mnemonic seed phrases with optional passphrases, and solsign then finds the keys that they produce by itself.

The key input sequence includes these steps:

1. solsign prints out the current list of signing keys: the public key of each key file, and the first public key of each set of seed words.
2. solsign prompts: `Enter mnemonic seed words of next key, or press ENTER to continue:`
3. If the user presses ENTER without supplying any other input, the key input phase is ended. **Note:** the mnemonic seed words will not be echoed to the screen as they are typed.
4. If the user enters a mnemomic word sequence, solsign then issues the prompt: `Enter passphrase seed, or press ENTER for no passphrase`
5. If the user pressed ENTER without entering a passphrase, then no passphrase is used.  **Note:** the passphrase will not be echoed to the screen as it is typed.
6. solsign then derives the keys that common wallets would produce from the mnemonic and passphrase.  There is nothing to choose: when a transaction is input, solsign signs it with whichever of these keys it needs.  Only the first public key is shown, which is that of the first account of most wallets (`m/44'/501'/0'/0'`).  If it is not the one that your wallet shows for its first account, then the mnemonic or passphrase may have been mistyped, which is not reported as an error since it just produces different keys.  If you use a different kind of key, such as one made by `solana-keygen`, then the public key shown will not be yours, but solsign can still sign with your key.
7. This process repeats until the user presses ENTER at the mnemonic prompt indicating that there are no more keys to add.

The keys that solsign derives from each mnemonic and passphrase are:

| Derivation path | Used by |
|---|---|
| None (directly from the seed) | `solana-keygen` by default |
| `m/44'/501'` | The solana command line programs' `prompt:` |
| `m/44'/501'/N'/0'` | Phantom and most other wallets |
| `m/44'/501'/N'` | Ledger devices |
| `m/44'/501'/0'/N'` | Previous versions of solsign |

N is the number of the account, starting from 0.  The first 100 accounts are derived.

After keys have been input, solscan prompts the user to enter a challenge password with this text:

`  Enter a password to be challenged with before transactions are signed
  or press ENTER for no signing challenge password:`

The user may enter a password which they then must re-enter before any transaction will be signed by solsign: once for each batch of transactions.  **Note**
that the password will not be visible when typed at any point.  Entering a challenge password is **highly recommended**
as it protects the user from an intruder who could gain access to the command line and sign transactions using the
user's keys.  The intruder will not know the challenge password that was entered and thus will be unable to sign any
transactions.

solsign then enters a loop in which it reads batches of Base64 encoded transactions from standard input, signs them, and prints results to standard output.  It stops after a single batch if the `--no-prompt` command line argument was given, otherwise loops continuing to wait for and process batches until standard input ends.

A batch is one or more transactions, separated by blank lines, and ended by two blank lines in a row, or by the end of input.  So to sign a single transaction, enter it and then press ENTER twice more; to sign many, paste them all in at once, separated by blank lines, and then do the same.  The blank lines between transactions are optional: transactions can also be on consecutive lines, or even run together with nothing between them, since solsign can tell from what each transaction holds where it ends.  The one exception is a transaction whose Base64 ends part way through a group of 4 characters, without the `=` padding that most programs add, followed by another on the same line: then it cannot be told apart from a transaction followed by extra bytes, and is rejected.  Blank lines between transactions are still worth using, since they show solsign where each must end, so that a transaction with its end missing is rejected rather than joined to the next one.  Blank lines before the first transaction of a batch are ignored.

A transaction may be split over several lines.  If a blank line follows a transaction that is incomplete or invalid, then it is rejected.  A transaction that is followed by any extra data, or that is invalid in any other way, is rejected too, and then whatever lines follow it, up to the next blank line, are skipped, since they are probably the rest of it.  Each transaction that is rejected is reported by its number in the batch, counting from 1.  Legacy and version 0 transactions are supported, of up to 1232 bytes, which is the most that Solana accepts.

**A batch is signed only if every one of its transactions is acceptable.**  If any is rejected, then once the batch has ended, solsign reports that nothing was signed, and does not display, sign, or output any of the transactions of the batch, so there is never any doubt about which of them were signed.  Then the whole batch can be entered again, without the transactions that were rejected.  A transaction that solsign has none of the keys for, or not all of them, is not rejected: it is output partially signed, as described below.

A version 0 transaction can use accounts whose addresses are not in the transaction itself, but in on-chain address lookup tables.  solsign works off-line, so it cannot know these addresses: it displays them as `UNKNOWN`, with the lookup table and entry that holds each, and prints a warning.  Look these addresses up by other means before accepting such a transaction.

Errors are printed to standard error.  The exit status is zero only if no input was rejected, and with `--no-prompt`, a batch of transactions was processed, which includes one that still needs the signatures of others.  With `--no-prompt`, solsign ends as soon as a batch is rejected.

When a batch of transactions is input, solsign displays everything that each holds, numbered if there is more than one: its fee payer, recent blockhash, and signers, and the program, accounts, and data of each instruction.  The data is shown as hexadecimal bytes, since solsign does not know what each program's instructions mean.  The transaction is displayed on standard error, so that standard output has only the results.

**Important:** solsign does not ask whether to sign the transactions.  Verify the contents that it displays, and use the resulting signatures or signed transactions only if the transactions are acceptable to you.

Any signatures that the transaction already has are verified.  An invalid one, such as a signature made before the transaction was changed, is removed, and reported in the list of signers.  It is replaced if solsign has the key; otherwise, that signer must sign again.

solsign then signs each transaction with whatever matching keys it has.  For a batch of only one transaction, then if the transaction is completely signed, it outputs:

`Transaction is complete:`

Followed by a Base64 encoded version of the completely signed transaction, all on one line so that it can be pasted into other programs, and then followed by:

`Signature:`

With the signature of the transaction as the last item printed.

If the transaction was not completely signed, but still requires more signers, then solsign will print:

`Pubkeys still needed to sign:`

Followed by a list of public keys of the keypairs that still must sign the transaction, then followed by:

`Partially signed transaction:`

And then the Base64 encoded version of the partially signed transaction, also all on one line, ready to be used in subsequent solsign invocations to continue signing.

For a batch of several transactions, the output is in the same order, with everything for all of the transactions together:

1. If any transaction is not completely signed, `Pubkeys still needed to sign:`, followed by the number of each such transaction, and the public keys that still must sign it.
2. `Transactions are complete:`, `Partially signed transactions:`, or, if only some are complete, `Signed transactions, with transactions 2 and 3 only partially signed:`.  Then every signed transaction, in Base64, each on one line, in the order that they were entered, separated by blank lines.  These can be pasted into solsign again as a batch, for the next signer.
3. If any transaction is complete, `Signatures:`, and then the signature of each transaction, one on each line, in the same order.  In place of the signature of a transaction that is only partially signed is `None, transaction 2 is only partially signed`.

# Example Session #

Here is an example of using solsign being used to sign a transaction.  Comments are interspersed:

```
$ solsign /tmp/key.json
```

solsign is started with a single key file to use for signing (/tmp/key.json).
It is not necessary to start with a file; a user could instead just enter
the key using mnemonic and passphrase later.

```

  Public keys provided thus far:

    C7e6JVJQ2FnrLvETJ2KMHR8pvwSDJcQ2n8UTFaZz3yEy
```

solsign prints the keys that it knows about and can sign transactions with.

```

  Enter mnemonic seed words of next key, or press ENTER to continue:


  Enter passphrase seed, or press ENTER for no passphrase:
```

The user has chosen to enter a mnemonic seed phrase and passphrase.  These
are not displayed as they are typed.

```

  Public keys provided thus far:

    C7e6JVJQ2FnrLvETJ2KMHR8pvwSDJcQ2n8UTFaZz3yEy
    CfRpvpSDq3kfvxrYyLqw1E1UQHnHD5aiLJ6vXeRJc98W (from seed words)

  Enter mnemonic seed words of next key, or press ENTER to continue:

```

solsign shows that new keys are available for signing - those that the user
just entered.  The same mnemonic and passphrase produce different keys
depending on the program that was used to generate the key, and on the number
of the account within a wallet.  The user does not need to know any of that:
solsign has derived all of the usual ones, and will use whichever of them a
transaction needs.  It shows only the first, which is the public key that most
wallets show for their first account.

The user presses ENTER now to decline entering
more keys.

```

  Enter a password to be challenged with before transactions are signed
  or press ENTER for no signing challenge password:

```

The user has entered a password that will be used to challenge them
before every batch of transactions is to be signed, to ensure that only the user
is able to sign transactions.  This helps in situations where solsign
is left running for a long time, waiting to accept new transactions
for signing.  The password challenge ensures that no one else can walk
up to the user's terminal and sign transactions.

Note that the challenge password is not saved anywhere and so for every
run of solsign the user can and should choose a new unique password
for that run.  If the password is forgotten, it's a simple thing to
restart solsign and type in a new password to use.


```

  Enter Base64 encoded transactions, then two blank lines:

```

solsign is now waiting for transactions to be entered.

```

AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABAAcPpSP6/XjGgrH6v7iCy7QQOeOQBPwglBAk9Jy6QyeSwSpPb+EUsfYZyL62JkOHBWY52pVBwq0oLK4uTwWtaNHTv3tz5xPtCaHjGkJYHJH/BA1HTzS7j/hQTPgHtfJEJzoHhRIKD3+birK4FGp9UCjyEDhlMU/LjvCCfMf2+XvsNWSOMvkiyxpjfBXOn304hEPQliTMS85DRtUEgx4Cxd9ergJlqycce6gJ0gKAD8LOUY6W3cIpDz7GqVwAc/9PSL6KoHEUh6vG6a8uC4MiZduBbIveTuvg6ssUHcgA9hS7utuumN1RTvJI/arQIHQgqWJ7SfBTaflWjdefWROfCmSOxQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAT0U9YrEr9wvxm7fiypSDWhnhQDstuaKolGxPYp1m5OqMlyWPTiSJ8bs9ECkUjg2DC1oTmdr/EIQEjnvY2+n4WZnNE8PV/r7jqaHrzOqvvKZNn5JYxJCHl/cO22HkjM+LC3BlsePRfEU4nVJ/awTDzVi4bHMaoP21SbbRvAP4KUYGlZAfwZF6jQzN8J60SCFssIJXW4MY1QnXxrDjna74MQbd9uHXZaGT2cvhRs7reawctIXtX1s3kTqM9YV+/wCpwD34W2dbMjp93Injd9sI5B+MqhHQPT6cjVRD78sNwNkBDRAACQQDBgECCwcABQ0OCgwIEAgAAAAAAAAAAGXNHQAAAAA=



  Enter challenge password (5 attempts remaining): 
  Enter challenge password (4 attempts remaining): 
  Enter challenge password (3 attempts remaining):

```

The user copy-pastes a Base64 encoded transaction in for signing, and
presses ENTER twice more to end the batch.  It could have been many
transactions, separated by blank lines.  The user examines the
transaction that solsign displays (not shown here), and then takes
a few attempts to properly enter their challenge password.

```

  Transaction is complete:

Ab+EThyFDLUilIm6Dm1VDcZ+6ivtOH5G77IrcdsCeFJ1avmPmO0NPDHzHB9FNQr4UYptrc+O6zi0r4sYg1s3KQABAAcPpSP6/XjGgrH6v7iCy7QQOeOQBPwglBAk9Jy6QyeSwSpPb+EUsfYZyL62JkOHBWY52pVBwq0oLK4uTwWtaNHTv3tz5xPtCaHjGkJYHJH/BA1HTzS7j/hQTPgHtfJEJzoHhRIKD3+birK4FGp9UCjyEDhlMU/LjvCCfMf2+XvsNWSOMvkiyxpjfBXOn304hEPQliTMS85DRtUEgx4Cxd9ergJlqycce6gJ0gKAD8LOUY6W3cIpDz7GqVwAc/9PSL6KoHEUh6vG6a8uC4MiZduBbIveTuvg6ssUHcgA9hS7utuumN1RTvJI/arQIHQgqWJ7SfBTaflWjdefWROfCmSOxQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAT0U9YrEr9wvxm7fiypSDWhnhQDstuaKolGxPYp1m5OqMlyWPTiSJ8bs9ECkUjg2DC1oTmdr/EIQEjnvY2+n4WZnNE8PV/r7jqaHrzOqvvKZNn5JYxJCHl/cO22HkjM+LC3BlsePRfEU4nVJ/awTDzVi4bHMaoP21SbbRvAP4KUYGlZAfwZF6jQzN8J60SCFssIJXW4MY1QnXxrDjna74MQbd9uHXZaGT2cvhRs7reawctIXtX1s3kTqM9YV+/wCpwD34W2dbMjp93Injd9sI5B+MqhHQPT6cjVRD78sNwNkBDRAACQQDBgECCwcABQ0OCgwIEAgAAAAAAAAAAGXNHQAAAAA=

  Signature:

   4q5sbcseTSPcc9V8iPDE6JMJtznbWDM9xaUWatPo8sk8c65RQxobuDFWvwxFKFQPh7b2yDvbHh1YXVVgYKdQwrMu

```

The keys that the user supplied to solsign were sufficient for signing the
transaction.  The completely signed transaction is printed out in Base64
encoding, as well as the transaction signature (i.e. transaction id) of
the transaction.

Hopefully the user has a program available to them for accepting this text
and submitting the signed transaction for execution.  The author, for
example, has a Discord bot that will do this as part of a defi system
under development.

```

  Enter Base64 encoded transactions, then two blank lines:

$
```

solsign waits for more transactions to sign, but the user instead
typed Ctrl-D to end input; solsign exits and the user is returned to
their shell prompt.

```
$ solsign --help

Usage: solsign [--help]
       solsign [--no-prompt] [KEY_FILE]...

  solsign reads Solana transactions in Base64 encoded format from stdin,
  displays them, signs them, writes signed transactions and signatures to
  stdout.

  On start-up, solsign reads any private key files specified on the command
  line. It also prompts for mnemonic and passcode combinations, and derives
  from each the keys of the first 100 accounts of common kinds of wallet.
  Collectively these signing keys become available to the program to sign
  transactions.

  After reading in private keys, solsign asks the user to supply a challenge
  password which will be used to ensure that the correct user is signing
  subsequent transactions.  Entering a password is highly recommended as it
  will protect the user in case an intruder gains access to the command
  line.

  solsign then enters a loop where it waits to read batches of Base64
  encoded transactions from standard input.  The transactions of a batch
  may be separated by blank lines, and the batch ends at two blank lines
  in a row, or at the end of input.  If any transaction of a batch is
  invalid, then none of the batch is displayed or signed.  After each
  batch is read in, solsign displays the contents of each of its
  transactions on stderr.  The user should verify them, and use the
  resulting signatures only if the transactions are acceptable.  Then, if
  there was a challenge password set, solsign will require the user to
  supply that password before proceeding.
  For any signatures not provided within the transactions, if the key
  required for that signature was provided to solsign, the transaction will
  be signed with that key.

  After all possible signatures are applied, the pubkeys which must still
  sign any transaction that is not completely signed are printed.  Then all
  of the signed transactions are printed in Base64 encoded format, in order,
  ready to be submitted, or for further signing of those that are only
  partially signed.  Then the signature of each transaction that is
  completely signed is printed, in the same order.

  Errors are printed to stderr. The exit status is zero only if no input
  was rejected and, with --no-prompt, a batch of transactions was
  processed.

```

# License #

GPLv3, see LICENSE.txt.
