use ed25519_dalek::Signer;
use std::collections::HashMap;
use std::io::{BufRead, Read};
use zeroize::Zeroize;

/**
 * Accepts Base64 encoded Solana transactions.
 *
 * Inputs:
 *    - Private keys from a solana command line compatible json file
 *    - mnemonic and passcode typed into command line
 *    - Solana transaction in Base64 encoded format on stdin
 *
 * Actions:
 *    - Sign transaction with one or more private keys
 *
 * Outputs:
 *    - Base64 encoded version of the transaction (after signing, if tx still not complete)
 *    - Signature of the transaction, i.e. the fee payer signature (if tx is complete)
 **/


/*      4567890123456789012345678901234567890123456789012345678901234567890123456789 */
#[rustfmt::skip]
fn usage_string() -> String
{
    "\nUsage: solsign [--help]\n\
    \x20      solsign [--no-prompt] [KEY_FILE]...\n\n\
    \x20 solsign reads Solana transactions in Base64 encoded format from stdin,\n\
    \x20 displays them, signs them, writes signed transactions and signatures to\n\
    \x20 stdout.\n\n\
    \x20 On start-up, solsign reads any private key files specified on the command\n\
    \x20 line. It also prompts for mnemonic and passcode combinations, and derives\n\
    \x20 from each the keys of the first 100 accounts of common kinds of wallet.\n\
    \x20 Collectively these signing keys become available to the program to sign\n\
    \x20 transactions.\n\n\
    \x20 After reading in private keys, solsign asks the user to supply a challenge\n\
    \x20 password which will be used to ensure that the correct user is signing\n\
    \x20 subsequent transactions.  Entering a password is highly recommended as it\n\
    \x20 will protect the user in case an intruder gains access to the command\n\
    \x20 line.\n\n\
    \x20 solsign then enters a loop where it waits to read Base64 encoded\n\
    \x20 transactions from standard input. After each encoded transaction is read\n\
    \x20 in, solsign displays its contents on stderr.  The user should verify them,\n\
    \x20 and use the resulting signature only if the transaction is acceptable.\n\
    \x20 Then, if there was a challenge password set, solsign will require the\n\
    \x20 user to supply that password before proceeding.\n\
    \x20 For any signatures not provided within the transaction, if the key\n\
    \x20 required for that signature was provided to solsign, the transaction will\n\
    \x20 be signed with that key.\n\n\
    \x20 After all possible signatures are applied, if the transaction is still not\n\
    \x20 completely signed, then the list of pubkeys which must still sign the\n\
    \x20 transaction is printed, along with the Base64 encoded version of the\n\
    \x20 partially signed transaction is printed, ready for further signing.\n\n\
    \x20 If after signing, the transaction is completely signed, then the signature\n\
    \x20 of the transaction is printed.\n\n\
    \x20 Errors are printed to stderr. The exit status is zero only if no input\n\
    \x20 was rejected or, with --no-prompt, if a transaction was processed.\n".to_string()
}

// This comes from solana validator code base, which requires all transactions to fit inside an IPV4 UDP packet
// minus some overhead
pub const MAXIMUM_TRANSACTION_BYTES : u16 = 1232;

// The length of the Base64 encoding of that many bytes: 4 characters for every 3 bytes, rounded up
const MAXIMUM_TRANSACTION_CHARACTERS : usize = (MAXIMUM_TRANSACTION_BYTES as usize).div_ceil(3) * 4;

// The most bytes accepted in a line of input.  This is far more than any transaction needs, to leave room for
// whitespace.
const MAXIMUM_LINE_BYTES : usize = 16 * 1024;

// (1232 - (4 + 32 + 1) - 1) / 64
pub const MAXIMUM_ED25519_SIGNATURES_COUNT : u8 = 18;

// (1232 - (1 + 32 + 1) - 4) / 32
pub const MAXIMUM_ADDRESSES_COUNT : u8 = 37;

// (1232 - (1 + 4 + 32) - (1 + 1 + 2 + 1))
pub const MAXIMUM_INSTRUCTION_ADDRESS_INDEX_COUNT : u16 = 1190;

// (1232 - (1 + 4 + 32) - 1) - 2
pub const MAXIMUM_INSTRUCTION_DATA_COUNT : u16 = 1192;

// (1232 - (1 + 4 + 32) - 2) / 3
pub const MAXIMUM_INSTRUCTIONS_COUNT : u16 = 397;

#[derive(Clone, PartialEq)]
struct Pubkey(pub [u8; 32]);

#[derive(Clone)]
struct Sha256Digest(pub [u8; 32]);

#[derive(Clone, PartialEq)]
struct Address(pub [u8; 32]);

#[derive(Clone)]
struct PubkeyWithSignature
{
    pub pubkey : Pubkey,

    // The bytes of the signature, which are not necessarily those of a valid one until remove_invalid_signatures has
    // been called
    pub signature : Option<[u8; 64]>
}

// A decoded transaction, either a legacy one or a version 0 one.  Only the signatures can be changed: the rest is for
// display, and what is signed and encoded is always message, which holds the original bytes.
struct Transaction
{
    // None for a legacy transaction
    pub version : Option<u8>,

    // The message, which is everything but the signatures, exactly as it was input.  This is what is signed.
    pub message : Vec<u8>,

    pub signed_read_write_addresses : Vec<PubkeyWithSignature>,

    pub signed_read_only_addresses : Vec<PubkeyWithSignature>,

    pub unsigned_read_write_addresses : Vec<Address>,

    pub unsigned_read_only_addresses : Vec<Address>,

    pub recent_blockhash : Option<Sha256Digest>,

    pub instructions : Vec<Instruction>,

    // Always empty for a legacy transaction
    pub address_table_lookups : Vec<AddressTableLookup>
}

struct Instruction
{
    pub program_address : Address,

    pub accounts : Vec<InstructionAccount>,

    pub data : Vec<u8>
}

#[derive(Clone)]
struct InstructionAccount
{
    pub address : AccountAddress,

    pub is_signed : bool,

    pub is_read_write : bool
}

// The address of an account used by an instruction
#[derive(Clone)]
enum AccountAddress
{
    // The address is in the transaction itself
    Known(Address),

    // The address is the one at the given index of the on-chain address lookup table at the given address.  It cannot
    // be known without asking the network.
    Lookup(Address, u8)
}

// The entries of an on-chain address lookup table which a version 0 transaction uses
struct AddressTableLookup
{
    pub table_address : Address,

    pub read_write_indexes : Vec<u8>,

    pub read_only_indexes : Vec<u8>
}

const EMPTY_RECENT_BLOCKHASH : Sha256Digest = Sha256Digest([0_u8; 32]);

const EMPTY_SIGNATURE_BYTES : [u8; 64] = [0_u8; 64];

// To be implemented: read a character in terminal raw mode, i.e. the moment that the user types a character,
// return the typed character.  This prevents having to press return after entering a transaction, or after
// entering a command key.
//
// This is hard to do in a cross-platform (or even single-platform!) manner in Rust, so for the moment, just punt
// and require the return
//
// The returned value is the ASCII representation of a key on a keyboard.
//
// Returns None if stdin() has been closed (i.e. end of input)
//fn read_character() -> Option<u8>
//{
//    let mut line = "".to_string();
//
//    loop {
//        match std::io::stdin().read_line(&mut line) {
//            Ok(_) => {
//                if line.len() == 0 {
//                    // End of input
//                    return None;
//                }
//                let line = line.replace("\n", "").replace("\r", "");
//                if line.len() > 0 {
//                    return Some(line.bytes().nth(0).unwrap());
//                }
//                // Else continue loop
//            },
//
//            Err(_) => return None
//        }
//    }
//}

// The following were all cribbed from solana's code base: sdk/src/signer/keypair.rs:
// keypair_from_seed
// keypair_from_seed_and_derivation_path
// bip32_derived_keypair
// generate_seed_from_seed_phrase_and_passphrase
fn keypair_from_seed(seed : &[u8]) -> Result<ed25519_dalek::SigningKey, String>
{
    // Only the first 32 bytes of the seed are used
    let secret : &[u8; ed25519_dalek::SECRET_KEY_LENGTH] =
        seed.first_chunk().ok_or("Seed is too short".to_string())?;
    Ok(ed25519_dalek::SigningKey::from_bytes(secret))
}

fn keypair_from_seed_and_derivation_path(
    seed : &[u8],
    derivation_path : derivation_path::DerivationPath
) -> Result<ed25519_dalek::SigningKey, String>
{
    bip32_derived_keypair(seed, derivation_path).map_err(|err| err.to_string().into())
}

fn bip32_derived_keypair(
    seed : &[u8],
    derivation_path : derivation_path::DerivationPath
) -> Result<ed25519_dalek::SigningKey, String>
{
    let extended = ed25519_dalek_bip32::ExtendedSigningKey::from_seed(seed)
        .and_then(|extended| extended.derive(&derivation_path))
        .map_err(|e| e.to_string())?;
    Ok(extended.signing_key)
}

fn generate_seed_from_seed_phrase_and_passphrase(
    seed_phrase : &str,
    passphrase : &str
) -> Vec<u8>
{
    const PBKDF2_ROUNDS : u32 = 2048;
    const PBKDF2_BYTES : usize = 64;

    let salt = format!("mnemonic{}", passphrase);

    let mut seed = vec![0u8; PBKDF2_BYTES];
    pbkdf2::pbkdf2::<hmac::Hmac<sha2::Sha512>>(seed_phrase.as_bytes(), salt.as_bytes(), PBKDF2_ROUNDS, &mut seed);
    seed
}

// Protection of secrets in memory -------------------------------------------------------------------------------------
//
// The secrets that solsign handles are the mnemonics, passphrases, and seeds that keys are derived from; the contents
// of key files; the keys; and the challenge password.  The keys and challenge password are needed for as long as
// solsign runs.  The others are only needed briefly, and mnemonics are the most valuable of all: a mnemonic gives
// access to every account of a wallet, where a key gives access to only one.  So the others are wiped from memory once
// they have been used:
//
// - WipingAllocator wipes all memory on the heap when it is freed.  This includes the copies made by libraries, and
//   those left behind when a String or Vec grows, which could not be wiped otherwise.
// - wipe_stack wipes what function calls that have returned left on the stack.
//
// And protect_memory asks the operating system to keep the memory of solsign away from the disk and other programs.
//
// None of this protects against a user with administrator privileges, or against hibernation, which writes all memory
// to disk.

// Allocates memory as the standard allocator does, but overwrites it with zeroes before freeing it.  realloc is not
// implemented here because its default implementation, which is to allocate, copy, and free, then wipes the old memory.
struct WipingAllocator;

unsafe impl std::alloc::GlobalAlloc for WipingAllocator
{
    unsafe fn alloc(
        &self,
        layout : std::alloc::Layout
    ) -> *mut u8
    {
        unsafe { std::alloc::System.alloc(layout) }
    }

    unsafe fn dealloc(
        &self,
        ptr : *mut u8,
        layout : std::alloc::Layout
    )
    {
        unsafe {
            // Any of the memory may never have been written to, hence MaybeUninit.  Unlike an ordinary write to memory
            // that is about to be freed, zeroize is never optimized away.
            std::slice::from_raw_parts_mut(ptr as *mut std::mem::MaybeUninit<u8>, layout.size()).zeroize();
            std::alloc::System.dealloc(ptr, layout)
        }
    }
}

#[global_allocator]
static ALLOCATOR : WipingAllocator = WipingAllocator;

// Overwrites with zeroes the part of the stack beyond that of the caller, where functions that the caller has called
// left their local variables.  This must not be inlined, or it would use the caller's part of the stack instead.
#[inline(never)]
fn wipe_stack()
{
    // Much more than is used by any of the functions that handle secrets
    let mut unused = [0_u8; 128 * 1024];
    unused.zeroize();
    std::hint::black_box(&unused);
}

// Asks the operating system to keep the memory of this program from being written to disk or read by other programs, as
// far as each operating system allows.  Must be called before any secrets are read.
fn protect_memory()
{
    // Do not write memory to a file if the program crashes
    #[cfg(unix)]
    unsafe {
        let limit = libc::rlimit { rlim_cur : 0, rlim_max : 0 };
        if libc::setrlimit(libc::RLIMIT_CORE, &limit) != 0 {
            eprintln!("\nWARNING: Failed to disable core dumps: {}", std::io::Error::last_os_error());
        }
    }

    #[cfg(target_os = "linux")]
    unsafe {
        // Do not let other programs of the same user read memory, through /proc or as a debugger does.  This also
        // disables core dumps that are sent to a program, which the limit above does not.
        if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
            eprintln!(
                "\nWARNING: Failed to prevent other programs from reading memory: {}",
                std::io::Error::last_os_error()
            );
        }

        // Do not swap memory to disk.  This includes memory that is allocated later, and allocating any beyond the
        // limit on locked memory would then fail, ending the program.  So only do this if the limit is well above what
        // solsign needs, which is less than 4 MB.
        const REQUIRED_LIMIT : libc::rlim_t = 8 * 1024 * 1024;
        let mut limit = libc::rlimit { rlim_cur : 0, rlim_max : 0 };
        if (libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) != 0) ||
            (limit.rlim_cur < REQUIRED_LIMIT) ||
            (libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) != 0)
        {
            eprintln!("\nWARNING: Memory cannot be locked, so secrets could be written to swap space on disk.");
            eprintln!("To avoid this, raise the limit on locked memory (ulimit -l) to at least 8192.");
        }
    }
}

// Returns the base-58 encoded public key of keypair
fn public_key_string(keypair : &ed25519_dalek::SigningKey) -> String
{
    bs58::encode(keypair.verifying_key().to_bytes()).into_string()
}

// How many accounts of each kind of wallet keys are derived for
const DERIVED_ACCOUNTS_COUNT : u32 = 100;

// Derives every key that a user of common wallets is likely to have from the seed of a mnemonic and passphrase.
// Wallets differ in how they do this, and users generally do not know how theirs does, so rather than ask, all of these
// are derived, and whichever ones a transaction needs are used.  Each derived key can only sign for its own public key.
// The kinds are:
//
//    (no path)            The seed itself, as used by solana-keygen unless told otherwise
//    m/44'/501'           The root path, as used by the solana command line's prompt: without a key
//    m/44'/501'/N'        Account N, as used with Ledger devices
//    m/44'/501'/N'/0'     Account N, as used by Phantom and most other wallets
//    m/44'/501'/0'/N'     Not known to be common, but previous versions of solsign offered these
//
// The first key returned is m/44'/501'/0'/0', which is the first account of most wallets.
fn derive_keypairs(seed : &[u8]) -> Result<Vec<ed25519_dalek::SigningKey>, String>
{
    let mut paths = vec![vec![44, 501, 0, 0], vec![44, 501]];

    for n in 0..DERIVED_ACCOUNTS_COUNT {
        paths.push(vec![44, 501, n]);
        // When n is 0, both of these are m/44'/501'/0'/0', which is already in paths
        if n > 0 {
            paths.push(vec![44, 501, n, 0]);
            paths.push(vec![44, 501, 0, n]);
        }
    }

    let mut keypairs = vec![];

    for path in paths {
        let path : Vec<derivation_path::ChildIndex> =
            path.into_iter().map(|n| derivation_path::ChildIndex::Hardened(n)).collect();
        keypairs.push(keypair_from_seed_and_derivation_path(seed, derivation_path::DerivationPath::new(path))?);
    }

    keypairs.push(keypair_from_seed(seed)?);

    Ok(keypairs)
}

// Prints bytes as Base64, all on one line and not indented, so that it can be copied and pasted into programs that do
// not accept whitespace, such as Solana Explorer
fn print_base64(bytes : &[u8])
{
    println!("{}", base64::encode(bytes));
}

// Ends the program after a failure to read a line typed at the terminal by the user.  End of input is the user choosing
// to quit, which is not an error; anything else, such as there being no terminal, is.
fn exit_on_terminal_error(e : std::io::Error) -> !
{
    if e.kind() == std::io::ErrorKind::UnexpectedEof {
        println!("\n");
        std::process::exit(0);
    }

    eprintln!("\nERROR: Failed to read from terminal: {}\n", e);
    std::process::exit(-1);
}

// Returns a description of why tx, which is Base64 input that does not (yet) hold a complete transaction, does not
fn describe_incomplete(tx : &str) -> String
{
    match base64::decode(tx) {
        Ok(_) => "the transaction is incomplete".to_string(),
        Err(e) => format!("the transaction is incomplete, or is not valid Base64 ({})", e)
    }
}

// Reads a line from stdin, including its line ending, if it has one.  Returns an empty string at the end of input, and
// None if the line was longer than MAXIMUM_LINE_BYTES, having skipped all of it.  Limiting the length of lines prevents
// input that is not a transaction at all from using up memory, of which little can be locked (see protect_memory).
fn read_transaction_line() -> Result<Option<String>, std::io::Error>
{
    let mut stdin = std::io::stdin().lock();

    let mut line = vec![];

    stdin.by_ref().take(MAXIMUM_LINE_BYTES as u64).read_until(b'\n', &mut line)?;

    if (line.len() < MAXIMUM_LINE_BYTES) || line.ends_with(b"\n") {
        return String::from_utf8(line)
            .map(Some)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "input is not text"));
    }

    // Skip the rest of the line
    loop {
        let available = stdin.fill_buf()?;
        if available.len() == 0 {
            return Ok(None);
        }
        let newline = available.iter().position(|b| *b == b'\n');
        let length = newline.map_or(available.len(), |i| i + 1);
        stdin.consume(length);
        if newline.is_some() {
            return Ok(None);
        }
    }
}

// Discards tx, the input so far, because it is not an acceptable transaction, telling the user why
fn reject_transaction(
    tx : &mut String,
    reason : &str
)
{
    eprintln!("\n  Transaction discarded: {}.  Nothing was signed.", reason);
    eprintln!("\n  Press ENTER, then enter the entire transaction again.\n");
    tx.clear();
}

impl Transaction
{
    // Writes to stderr everything that the transaction holds, for the user to examine before using its signature.
    // Nothing is interpreted: the data of each instruction is shown as hexadecimal bytes.  keys are the keys available
    // to sign with, by base-58 encoded public key.  removed are the addresses whose signatures were removed by
    // remove_invalid_signatures, which must be called first.
    //
    // This is written to stderr so that what is written to stdout remains just the results.
    pub fn display(
        &self,
        keys : &HashMap<String, ed25519_dalek::SigningKey>,
        removed : &[Pubkey]
    )
    {
        eprintln!("\n  Transaction:\n");
        eprintln!("    Version:          {}", match self.version {
            Some(version) => version.to_string(),
            None => "Legacy".to_string()
        });
        eprintln!("    Fee payer:        {}", self.signed_read_write_addresses[0].pubkey);
        eprintln!("    Recent blockhash: {}", match &self.recent_blockhash {
            Some(blockhash) => bs58::encode(blockhash.0).into_string(),
            None => "None".to_string()
        });

        eprintln!("\n    Signers:");
        for s in self.signed_read_write_addresses.iter().chain(&self.signed_read_only_addresses) {
            let status = if s.signature.is_some() {
                "already signed, signature is valid"
            }
            else if keys.contains_key(&s.pubkey.to_string()) {
                "to be signed now"
            }
            else {
                "key not available"
            };
            let problem = if removed.contains(&s.pubkey) { "INVALID signature removed, " } else { "" };
            eprintln!("      {} ({}{})", s.pubkey, problem, status);
        }

        for (i, instruction) in self.instructions.iter().enumerate() {
            eprintln!("\n    Instruction {} of {}:", i + 1, self.instructions.len());
            eprintln!("      Program: {}", instruction.program_address);

            eprintln!("      Accounts: {}", instruction.accounts.len());
            for (j, account) in instruction.accounts.iter().enumerate() {
                eprintln!(
                    "        {}. {} ({}{})",
                    j + 1,
                    account.address,
                    if account.is_read_write { "writable" } else { "read only" },
                    if account.is_signed { ", signer" } else { "" }
                );
            }

            eprintln!("      Data: {} bytes", instruction.data.len());
            for row in instruction.data.chunks(16) {
                eprintln!("        {}", row.iter().map(|b| format!("{:02x}", b)).collect::<Vec<String>>().join(" "));
            }
        }

        // An address can be listed by a transaction without being used by any of its instructions.  This has little
        // effect, but is shown so that nothing that the transaction holds is hidden.  The fee payer, which is always
        // the first address, and the other signers have already been shown.
        let unused : Vec<&Address> = self
            .unsigned_read_write_addresses
            .iter()
            .chain(&self.unsigned_read_only_addresses)
            .filter(|a| {
                !self
                    .instructions
                    .iter()
                    .any(|i| (i.program_address == **a) || i.accounts.iter().any(|account| account.address.is(a)))
            })
            .collect();

        if unused.len() > 0 {
            eprintln!("\n    Addresses not used by any instruction:");
            for address in unused {
                eprintln!("      {}", address);
            }
        }

        if self.address_table_lookups.len() > 0 {
            let list = |indexes : &[u8]| {
                if indexes.len() == 0 {
                    "None".to_string()
                }
                else {
                    indexes.iter().map(|i| i.to_string()).collect::<Vec<String>>().join(", ")
                }
            };

            eprintln!("\n    Address lookup tables used:");
            for lookup in &self.address_table_lookups {
                eprintln!("      {}", lookup.table_address);
                eprintln!("        Writable entries:  {}", list(&lookup.read_write_indexes));
                eprintln!("        Read only entries: {}", list(&lookup.read_only_indexes));
            }

            eprintln!("\n  WARNING: this transaction uses accounts whose addresses are not in the transaction,");
            eprintln!("  but in the on-chain lookup tables above.  solsign works off-line, so it cannot show");
            eprintln!("  these addresses.  Look them up by other means before accepting the transaction.");
        }
    }

    // Decodes a transaction from the beginning of r, advancing r past it.  Returns Err(None) if r ends before the
    // transaction does, and Err(Some(reason)) if r does not hold a transaction, no matter what might follow it.
    pub fn decode(r : &mut &[u8]) -> Result<Self, Option<String>>
    {
        let signatures_count = Self::decode_compact_u16(r)?;

        // Can't provide more signatures than allowed
        if signatures_count > (MAXIMUM_ED25519_SIGNATURES_COUNT as u16) {
            return Err(Some(format!(
                "Too many signatures in transaction: expected at most {}, got {}",
                MAXIMUM_ED25519_SIGNATURES_COUNT, signatures_count
            )));
        }

        let mut signatures = Vec::<Option<[u8; 64]>>::new();

        let mut buf = [0_u8; 64];

        for _ in 0..signatures_count {
            Self::read(r, &mut buf)?;
            signatures.push(if buf == EMPTY_SIGNATURE_BYTES {
                None
            }
            else {
                Some(buf)
            });
        }

        // Everything from here on is the message
        let message_start : &[u8] = *r;

        Self::read(r, &mut buf[0..1])?;

        // A legacy transaction's message begins with its count of signed addresses, which is always less than 128.
        // Any other version of transaction has an extra byte before that, which has the high bit set, and the version
        // number in the remaining bits.
        let version = if (buf[0] & 0x80) == 0x80 {
            let version = buf[0] & !0x80;
            if version != 0 {
                return Err(Some(format!(
                    "Version {} transactions are not supported, only legacy and version 0 transactions",
                    version
                )));
            }
            Self::read(r, &mut buf[0..1])?;
            Some(version)
        }
        else {
            None
        };

        Self::read(r, &mut buf[1..3])?;

        let total_signed_address_count = buf[0] as u16;

        if total_signed_address_count > (MAXIMUM_ADDRESSES_COUNT as u16) {
            return Err(Some(format!(
                "Too many signed addresses: expected at most {}, got {}",
                MAXIMUM_ADDRESSES_COUNT, total_signed_address_count
            )));
        }

        // Our encoder always produces all signatures, but uses all zero signatures for those signatures which were
        // not provided.  Other implementations may instead produce a short signatures list, which can only be
        // signatures in order, with unsupplied signatures being zero.
        if signatures_count > total_signed_address_count {
            return Err(Some(format!(
                "Too many signatures supplied: expected at most {}, got {}",
                total_signed_address_count, signatures_count
            )));
        }

        let signed_read_only_address_count = buf[1] as u16;

        if signed_read_only_address_count > total_signed_address_count {
            return Err(Some(format!(
                "Too many signed read only addresses: expected at most {}, got {}",
                total_signed_address_count, signed_read_only_address_count
            )));
        }

        let signed_read_write_address_count = total_signed_address_count - signed_read_only_address_count;

        if signed_read_write_address_count == 0 {
            return Err(Some("Minimum signed address count of 1 required for fee payer".to_string()));
        }

        let unsigned_read_only_address_count = buf[2] as u16;

        let minimum_address_count = total_signed_address_count + unsigned_read_only_address_count;

        let actual_address_count = Self::decode_compact_u16(r)?;

        if actual_address_count < minimum_address_count {
            return Err(Some(format!(
                "Too few addresses in header; {} supplied but at least {} required",
                actual_address_count, minimum_address_count
            )));
        }

        let unsigned_read_write_address_count = actual_address_count - minimum_address_count;

        let mut ret = Transaction {
            version,
            message : vec![],
            signed_read_write_addresses : vec![],
            signed_read_only_addresses : vec![],
            unsigned_read_write_addresses : vec![],
            unsigned_read_only_addresses : vec![],
            recent_blockhash : None,
            instructions : vec![],
            address_table_lookups : vec![]
        };

        let mut signatures_iter = signatures.into_iter();

        for _ in 0..signed_read_write_address_count {
            ret.signed_read_write_addresses.push(Self::decode_signature_from_header(&mut signatures_iter, r)?);
        }

        for _ in 0..signed_read_only_address_count {
            ret.signed_read_only_addresses.push(Self::decode_signature_from_header(&mut signatures_iter, r)?);
        }

        for _ in 0..unsigned_read_write_address_count {
            ret.unsigned_read_write_addresses.push(Self::decode_address(r)?);
        }

        for _ in 0..unsigned_read_only_address_count {
            ret.unsigned_read_only_addresses.push(Self::decode_address(r)?);
        }

        ret.recent_blockhash = Self::decode_recent_blockhash(r)?;

        let instruction_count = Self::decode_compact_u16(r)?;

        // The program index, account indexes, and data of each instruction.  The indexes cannot be resolved until the
        // address table lookups, which come after the instructions, have been read.
        let mut raw_instructions = Vec::<(u8, Vec<u8>, Vec<u8>)>::new();

        for i in 0..instruction_count {
            Self::read(r, &mut buf[0..1])?;

            let program_index = buf[0];

            let addresses_count = Self::decode_compact_u16(r)?;

            if addresses_count > MAXIMUM_INSTRUCTION_ADDRESS_INDEX_COUNT {
                return Err(Some(format!(
                    "Too many addresses in instruction {}: expected at most {} got {}",
                    i, MAXIMUM_INSTRUCTION_ADDRESS_INDEX_COUNT, addresses_count
                )));
            }

            let mut account_indexes = vec![0_u8; addresses_count as usize];

            Self::read(r, &mut account_indexes)?;

            let data_count = Self::decode_compact_u16(r)?;

            if data_count > MAXIMUM_INSTRUCTION_DATA_COUNT {
                return Err(Some(format!(
                    "Too many data bytes in instruction {}: expected at most {} got {}",
                    i, MAXIMUM_INSTRUCTION_DATA_COUNT, data_count
                )));
            }

            let mut data = vec![0_u8; data_count as usize];

            Self::read(r, &mut data)?;

            raw_instructions.push((program_index, account_indexes, data));
        }

        if version.is_some() {
            for _ in 0..Self::decode_compact_u16(r)? {
                ret.address_table_lookups.push(AddressTableLookup {
                    table_address : Self::decode_address(r)?,
                    read_write_indexes : Self::decode_indexes(r)?,
                    read_only_indexes : Self::decode_indexes(r)?
                });
            }
        }

        for (i, (program_index, account_indexes, data)) in raw_instructions.into_iter().enumerate() {
            // Programs cannot be looked up in tables; their addresses must be in the transaction itself
            let program_address = match ret.find_account_at_index(program_index) {
                Some(InstructionAccount { address : AccountAddress::Known(address), .. }) => address,
                _ => return Err(Some(format!("Invalid program id index {} for instruction {}", program_index, i)))
            };

            let mut accounts = Vec::<InstructionAccount>::new();

            for index in account_indexes {
                accounts.push(
                    ret.find_account_at_index(index)
                        .ok_or(format!("Invalid address index {} referenced from instruction {}", index, i))?
                );
            }

            ret.instructions.push(Instruction { program_address, accounts, data });
        }

        // The message is everything that was read since its start
        ret.message = message_start[..(message_start.len() - r.len())].to_vec();

        Ok(ret)
    }

    // Iterates over addresses that still need to provide a signature
    pub fn needed_signatures(&self) -> impl Iterator<Item = Pubkey>
    {
        let mut v : Vec<Pubkey> = self
            .signed_read_write_addresses
            .iter()
            .filter_map(|a| {
                if a.signature.is_some() {
                    None
                }
                else {
                    Some(a.pubkey.clone())
                }
            })
            .chain(self.signed_read_only_addresses.iter().filter_map(|a| {
                if a.signature.is_some() {
                    None
                }
                else {
                    Some(a.pubkey.clone())
                }
            }))
            .collect();

        v.sort_by_key(|a| format!("{}", a));

        v.dedup();

        v.into_iter()
    }

    // Removes every signature that is not a valid signature of the message by the address that it is for; so each such
    // address needs to sign again.  Returns the addresses whose signatures were removed.
    //
    // Signatures are checked as strictly as the Solana runtime checks them.
    pub fn remove_invalid_signatures(&mut self) -> Vec<Pubkey>
    {
        let mut removed = vec![];

        for s in self.signed_read_write_addresses.iter_mut().chain(self.signed_read_only_addresses.iter_mut()) {
            if let Some(signature) = s.signature {
                let valid = ed25519_dalek::VerifyingKey::from_bytes(&s.pubkey.0)
                    .and_then(|p| p.verify_strict(&self.message, &ed25519_dalek::Signature::from_bytes(&signature)))
                    .is_ok();

                if !valid {
                    s.signature = None;
                    removed.push(s.pubkey.clone());
                }
            }
        }

        removed
    }

    pub fn sign(
        &mut self,
        pubkey : &Pubkey,
        signature : ed25519_dalek::Signature
    ) -> Result<(), String>
    {
        for i in 0..self.signed_read_write_addresses.len() {
            if self.signed_read_write_addresses[i].pubkey == *pubkey {
                self.signed_read_write_addresses[i].signature = Some(signature.to_bytes());
            }
        }

        for i in 0..self.signed_read_only_addresses.len() {
            if self.signed_read_only_addresses[i].pubkey == *pubkey {
                self.signed_read_only_addresses[i].signature = Some(signature.to_bytes());
            }
        }

        Ok(())
    }

    // Returns the number of bytes that encode writes.  This can be more than were decoded, since signatures that have
    // not been provided can be left out of the input, but encode always writes zeroes in place of them.
    pub fn encoded_length(&self) -> usize
    {
        let total_signatures = self.signed_read_write_addresses.len() + self.signed_read_only_addresses.len();

        // The count of signatures is always less than 128, and so is encoded as one byte
        1 + (total_signatures * EMPTY_SIGNATURE_BYTES.len()) + self.message.len()
    }

    pub fn encode(
        &self,
        w : &mut dyn std::io::Write
    ) -> Result<(), String>
    {
        let total_signatures = self.signed_read_write_addresses.len() + self.signed_read_only_addresses.len();

        if total_signatures > (u16::MAX as usize) {
            return Err("Too many addresses".to_string());
        }

        Self::encode_compact_u16(total_signatures as u16, w)?;

        for signature in self.signed_read_write_addresses.iter().chain(&self.signed_read_only_addresses) {
            Self::encode_signature(signature.signature, w)?;
        }

        Self::write(w, &self.message)
    }

    // Only the shortest encoding of each value is accepted, as by the Solana runtime
    fn decode_compact_u16(r : &mut dyn std::io::Read) -> Result<u16, Option<String>>
    {
        let mut value = 0_u32;

        for i in 0..3 {
            let mut buf = [0_u8; 1];

            Self::read(r, &mut buf)?;

            // A final byte of zero adds nothing, so the encoding could have been shorter
            if (i > 0) && (buf[0] == 0) {
                break;
            }

            value |= ((buf[0] & !0x80) as u32) << (7 * i);

            if (buf[0] & 0x80) == 0 {
                return u16::try_from(value).map_err(|_| Some("Invalid count: too large".to_string()));
            }
        }

        Err(Some("Invalid encoding of a count".to_string()))
    }

    // Decodes a list of the indexes of entries of an address lookup table
    fn decode_indexes(r : &mut dyn std::io::Read) -> Result<Vec<u8>, Option<String>>
    {
        let mut indexes = vec![0_u8; Self::decode_compact_u16(r)? as usize];
        Self::read(r, &mut indexes)?;
        Ok(indexes)
    }

    fn decode_signature_from_header(
        signatures : impl IntoIterator<Item = Option<[u8; 64]>>,
        r : &mut dyn std::io::Read
    ) -> Result<PubkeyWithSignature, Option<String>>
    {
        let address = Self::decode_address(r)?;

        Ok(PubkeyWithSignature {
            pubkey : Pubkey(address.0),
            signature : signatures.into_iter().next().unwrap_or(None)
        })
    }

    fn decode_address(r : &mut dyn std::io::Read) -> Result<Address, Option<String>>
    {
        let mut buf = [0_u8; 32];
        Self::read(r, &mut buf)?;
        Ok(Address(buf))
    }

    fn decode_recent_blockhash(r : &mut dyn std::io::Read) -> Result<Option<Sha256Digest>, Option<String>>
    {
        let mut buf = [0_u8; 32];

        Self::read(r, &mut buf)?;

        if buf == EMPTY_RECENT_BLOCKHASH.0 {
            Ok(None)
        }
        else {
            Ok(Some(Sha256Digest(buf)))
        }
    }

    // Returns the account that instructions refer to by index.  The accounts are numbered in this order: the addresses
    // in the transaction itself, in the order that it lists them; then the writable entries of every address lookup
    // table; and then the read only entries of every address lookup table.
    fn find_account_at_index(
        &self,
        index : u8
    ) -> Option<InstructionAccount>
    {
        let known = |address : [u8; 32], is_signed, is_read_write| InstructionAccount {
            address : AccountAddress::Known(Address(address)),
            is_signed,
            is_read_write
        };

        let lookup = |table : &AddressTableLookup, index : &u8, is_read_write| InstructionAccount {
            address : AccountAddress::Lookup(table.table_address.clone(), *index),
            is_signed : false,
            is_read_write
        };

        self.signed_read_write_addresses
            .iter()
            .map(|s| known(s.pubkey.0, true, true))
            .chain(self.signed_read_only_addresses.iter().map(|s| known(s.pubkey.0, true, false)))
            .chain(self.unsigned_read_write_addresses.iter().map(|a| known(a.0, false, true)))
            .chain(self.unsigned_read_only_addresses.iter().map(|a| known(a.0, false, false)))
            .chain(
                self.address_table_lookups
                    .iter()
                    .flat_map(|t| t.read_write_indexes.iter().map(move |i| lookup(t, i, true)))
            )
            .chain(
                self.address_table_lookups
                    .iter()
                    .flat_map(|t| t.read_only_indexes.iter().map(move |i| lookup(t, i, false)))
            )
            .nth(index as usize)
    }

    fn encode_compact_u16(
        mut u : u16,
        w : &mut dyn std::io::Write
    ) -> Result<(), String>
    {
        let mut buf = [0_u8; 3];

        let mut v = (u & 0x7F) as u8;
        if u > 0x7F {
            buf[0] = v | 0x80;
            u >>= 7;
            v = (u & 0x7F) as u8;
            if u > 0x7F {
                buf[1] = v | 0x80;
                buf[2] = (u >> 7) as u8;
                Self::write(w, &buf)
            }
            else {
                buf[1] = v;
                Self::write(w, &buf[0..2])
            }
        }
        else {
            buf[0] = v;
            Self::write(w, &buf[0..1])
        }
    }

    fn encode_signature(
        signature : Option<[u8; 64]>,
        w : &mut dyn std::io::Write
    ) -> Result<(), String>
    {
        Self::write(w, signature.unwrap_or(EMPTY_SIGNATURE_BYTES).as_slice())
    }

    fn read(
        r : &mut dyn std::io::Read,
        buf : &mut [u8]
    ) -> Result<(), Option<String>>
    {
        match r.read_exact(buf) {
            Ok(_) => Ok(()),

            Err(e) => match e.kind() {
                std::io::ErrorKind::UnexpectedEof => Err(None),

                _ => Err(Some(e.to_string()))
            }
        }
    }

    fn write(
        w : &mut dyn std::io::Write,
        buf : &[u8]
    ) -> Result<(), String>
    {
        w.write_all(&buf).map(|_| ()).map_err(|e| format!("{}", e))
    }
}

fn main()
{
    protect_memory();

    let mut no_prompt = false;

    // This is a map from base-58 encoded public key to key
    let mut keys = HashMap::<String, ed25519_dalek::SigningKey>::new();

    // Lines describing the keys provided thus far, to show to the user
    let mut key_descriptions = Vec::<String>::new();

    // How many mnemonics have been entered
    let mut mnemonics_count = 0;

    let mut key_files = Vec::<String>::new();

    // Options can be anywhere among the arguments
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--help" => {
                println!("{}", usage_string());
                std::process::exit(0);
            },

            "--no-prompt" => no_prompt = true,

            // A key file whose name really does begin with -- can be given as ./--name
            option if option.starts_with("--") => {
                eprintln!("\nERROR: Unknown option {}\n\nUse --help to see how to use solsign.\n", option);
                std::process::exit(-1);
            },

            _ => key_files.push(arg)
        }
    }

    for key_file in key_files {
        let contents : String = std::fs::read_to_string(&key_file).unwrap_or_else(|e| {
            eprintln!("\nERROR: Failed to read key file {}: {}\n", key_file, e);
            std::process::exit(-1);
        });

        // A key file holds the 32 bytes of the private key followed by the 32 bytes of its public key, as decimal
        // numbers separated by commas, within [ and ].  These are wiped when they go out of scope.
        let mut private_key_bytes = zeroize::Zeroizing::new([0_u8; ed25519_dalek::KEYPAIR_LENGTH]);
        let mut count = 0;

        for value in contents.split(',') {
            let value = value.trim_matches(|c : char| c.is_whitespace() || (c == '[') || (c == ']'));
            let byte = u8::from_str_radix(value, 10).unwrap_or_else(|e| {
                eprintln!("\nERROR: Invalid key file value {}: {}\n", key_file, e);
                std::process::exit(-1);
            });
            if count < private_key_bytes.len() {
                private_key_bytes[count] = byte;
            }
            count += 1;
        }

        if count != private_key_bytes.len() {
            eprintln!(
                "\nERROR: Invalid private key file {}: expected {} bytes, got {}\n",
                key_file,
                private_key_bytes.len(),
                count
            );
            std::process::exit(-1);
        }

        let (private_half, public_half) = private_key_bytes.split_at(ed25519_dalek::SECRET_KEY_LENGTH);

        let dalek_keypair = keypair_from_seed(private_half).unwrap_or_else(|e| {
            eprintln!("\nERROR: Invalid private key file {}: {}\n", key_file, e);
            std::process::exit(-1);
        });

        // The public key is computed from the private key, so the one in the file is not needed.  But if they differ,
        // then the file is corrupt or has been altered, and should not be trusted.
        if dalek_keypair.verifying_key().to_bytes() != public_half {
            eprintln!(
                "\nERROR: Invalid private key file {}: its public key does not match its private key\n",
                key_file
            );
            std::process::exit(-1);
        }

        let public_key = public_key_string(&dalek_keypair);

        if keys.insert(public_key.clone(), dalek_keypair).is_none() {
            key_descriptions.push(public_key);
        }
    }

    wipe_stack();

    // If no-prompt, don't read keys in from stdin
    if !no_prompt {
        loop {
            println!("\n  Public keys provided thus far:\n");

            if key_descriptions.len() == 0 {
                println!("    None");
            }
            else {
                for description in &key_descriptions {
                    println!("    {}", description);
                }
            }

            let mnemonic =
                rpassword::prompt_password("\n  Enter mnemonic seed words of next key, or press ENTER to continue: ")
                    .unwrap_or_else(|e| exit_on_terminal_error(e));

            // Words are separated by exactly one space when the seed is computed, no matter how they were typed
            let mnemonic = mnemonic.split_whitespace().collect::<Vec<&str>>().join(" ");

            if mnemonic.len() == 0 {
                break;
            }

            let passphrase =
                rpassword::prompt_password("\n  Enter passphrase seed, or press ENTER for no passphrase: ")
                    .unwrap_or_else(|e| exit_on_terminal_error(e));

            let seed = generate_seed_from_seed_phrase_and_passphrase(&mnemonic, &passphrase);

            let keypairs = derive_keypairs(&seed).unwrap_or_else(|e| {
                eprintln!("\n{}\n", e);
                std::process::exit(-1);
            });

            // Show only the first public key, which is the one that most users know from their wallet.  The others
            // would mean nothing to most users; the ones that matter are seen when a transaction that needs them is
            // displayed.
            mnemonics_count += 1;
            key_descriptions.push(format!("{} (from seed words)", public_key_string(&keypairs[0])));

            for keypair in keypairs {
                keys.entry(public_key_string(&keypair)).or_insert(keypair);
            }

            // The mnemonic, passphrase, and seed are on the heap, and so are wiped as they go out of scope here
            wipe_stack();
        }
    }

    println!("");

    if keys.len() == 0 {
        eprintln!("  No keys provided, cannot sign.  Exiting.\n");
        std::process::exit(-1);
    }

    // Allow the user to provide a password that will be used to challenge them before each transaction is signed.
    // This improves security - in case the user steps away from their computer, no one else can sign transactions if
    // they don't know the password
    let password = if no_prompt {
        "".to_string()
    }
    else {
        rpassword::prompt_password(
            "  Enter a password to be challenged with before each transaction is signed\n  or press ENTER for no \
             signing challenge password: "
        )
        .unwrap_or_else(|e| exit_on_terminal_error(e))
    };

    let too_long = format!(
        "it is too long; the most that Solana accepts is {} bytes, which is {} characters of Base64",
        MAXIMUM_TRANSACTION_BYTES, MAXIMUM_TRANSACTION_CHARACTERS
    );

    // Set once any input has been rejected, so that the exit status shows it
    let mut rejected = false;

    loop {
        println!("\n  Enter Base64 encoded transaction:\n");

        // Read lines until a complete transaction is read in
        let mut tx = "".to_string();
        loop {
            let line = read_transaction_line().unwrap_or_else(|e| {
                eprintln!("\nERROR: Failed to read transaction: {}.  Nothing was signed.\n", e);
                std::process::exit(-1);
            });

            let mut line = match line {
                Some(line) => line,
                None => {
                    reject_transaction(&mut tx, &too_long);
                    rejected = true;
                    continue;
                }
            };

            // End of input
            if line.len() == 0 {
                if tx.len() > 0 {
                    eprintln!("\nERROR: Input ended, but {}.  Nothing was signed.\n", describe_incomplete(&tx));
                    std::process::exit(-1);
                }
                // With no_prompt, the program ends after it has signed a transaction, so it never did
                if no_prompt {
                    eprintln!("\nERROR: Input ended without a transaction to sign.  Nothing was signed.\n");
                    std::process::exit(-1);
                }
                println!("\n");
                std::process::exit(if rejected { -1 } else { 0 });
            }

            line.retain(|c| !c.is_whitespace());

            // A blank line always discards whatever incomplete input there is.  Otherwise, the remains of a transaction
            // that was missing its end would have the next transaction appended to them, and the result could decode as
            // a transaction that the user never intended to sign.
            if line.len() == 0 {
                if tx.len() > 0 {
                    eprintln!("  Transaction discarded: {}.  Nothing was signed.", describe_incomplete(&tx));
                    eprintln!("\n  Enter the entire transaction again.\n");
                    tx.clear();
                    rejected = true;
                }
                continue;
            }

            tx.push_str(&line);

            if tx.len() > MAXIMUM_TRANSACTION_CHARACTERS {
                reject_transaction(&mut tx, &too_long);
                rejected = true;
                continue;
            }

            // Attempt a decode.  Might be short because not all lines of the transaction have been provided yet.

            // Decode Base64
            match base64::decode(&tx) {
                Ok(bytes) => {
                    // Decoding advances this past the bytes that it uses, leaving any that follow the transaction
                    let mut remaining = bytes.as_slice();

                    match Transaction::decode(&mut remaining) {
                        // Nothing may follow a transaction.  If something does, then this is probably not the
                        // transaction that the user meant to enter, but the remains of an incomplete one with another
                        // appended to it, so it must not be signed.
                        Ok(_) if remaining.len() > 0 => {
                            reject_transaction(&mut tx, &format!("it is followed by {} extra bytes", remaining.len()));
                            rejected = true;
                        },

                        Ok(t) if t.encoded_length() > (MAXIMUM_TRANSACTION_BYTES as usize) => {
                            reject_transaction(
                                &mut tx,
                                &format!(
                                    "it is {} bytes with all of its signatures; the most that Solana accepts is {}",
                                    t.encoded_length(),
                                    MAXIMUM_TRANSACTION_BYTES
                                )
                            );
                            rejected = true;
                        },

                        // If a completely decoded transaction was found, sign it
                        Ok(mut decoded_tx) => {
                            // Signatures already in the transaction cannot be trusted: for example, the transaction
                            // may have been changed since it was signed.  Remove any that are not valid, so that they
                            // are either replaced below, or listed as still needed.
                            let removed = decoded_tx.remove_invalid_signatures();

                            // Show the user what is being signed.  It is signed without asking, so it is up to the user
                            // to examine it before using the result.
                            decoded_tx.display(&keys, &removed);

                            eprintln!("\n  IMPORTANT: Verify the transaction contents shown above.  Use the signature");
                            eprintln!("  or signed transaction below only if the transaction is acceptable to you.");

                            if password.len() > 0 {
                                println!("\n");
                                let mut attempts = 0;
                                loop {
                                    let prompt = format!(
                                        "  Enter challenge password ({} attempt{} remaining): ",
                                        (5 - attempts),
                                        if attempts == 4 { "" } else { "s" }
                                    );
                                    let password_attempt = rpassword::prompt_password(prompt).unwrap_or_else(|e| {
                                        eprintln!("\n  Password not entered: {}.  Nothing was signed.\n", e);
                                        std::process::exit(-1);
                                    });

                                    if password_attempt == password {
                                        println!("");
                                        break;
                                    }

                                    if attempts == 4 {
                                        eprintln!("\n  Password challenge failed.  Nothing was signed.\n");
                                        std::process::exit(-1);
                                    }

                                    attempts += 1;
                                }
                            }

                            // For every signature incomplete within the transaction, add that signature if we
                            // have the key, otherwise, put the bs58 encoded key in here.
                            let mut unsigned = Vec::<String>::new();
                            let mut signed_count = 0;
                            decoded_tx.needed_signatures().for_each(|pubkey| {
                                let pubkey_string = pubkey.to_string();
                                match keys.get(&pubkey_string) {
                                    Some(keypair) => {
                                        decoded_tx.sign(&pubkey, keypair.sign(&decoded_tx.message)).unwrap_or_else(|e| {
                                            eprintln!("\nFailed to sign with key {}: {}\n", pubkey_string, e);
                                            std::process::exit(-1);
                                        });
                                        signed_count += 1;
                                    },
                                    None => unsigned.push(pubkey_string)
                                }
                            });

                            if (signed_count == 0) && (unsigned.len() > 0) {
                                eprintln!("\n  NOTE: none of the keys provided can sign this transaction.");
                                if mnemonics_count > 0 {
                                    eprintln!("  If one of them should, then the seed words or passphrase may have");
                                    eprintln!("  been mistyped.  To enter them again, restart solsign.");
                                }
                            }

                            // Now output
                            let mut encoded_tx = vec![];
                            match decoded_tx.encode(&mut encoded_tx) {
                                Ok(()) => {
                                    // Now, if the transaction is completely signed, emit the signature
                                    if unsigned.len() == 0 {
                                        if let Some(signature) = decoded_tx.signed_read_write_addresses[0].signature {
                                            println!("\n  Transaction is complete:\n");
                                            print_base64(&encoded_tx);
                                            println!(
                                                "\n  Signature:\n\n   {}",
                                                bs58::encode(signature).into_string()
                                            );
                                        }
                                    }
                                    // Else, emit the partially signed tx
                                    else {
                                        println!("\n  Pubkeys still needed to sign:");
                                        unsigned.iter().for_each(|pubkey| println!("\n    {}", pubkey));
                                        println!("\n  Partially signed transaction:\n");
                                        print_base64(&encoded_tx);
                                    }
                                },
                                Err(e) => {
                                    eprintln!("\nERROR: Failed to encode signed transaction: {}\n", e);
                                    std::process::exit(-1);
                                }
                            }

                            break;
                        },

                        // The input cannot be a transaction, no matter what follows it
                        Err(Some(e)) => {
                            reject_transaction(&mut tx, &e);
                            rejected = true;
                        },

                        // The only other possibility is Err(None) => incomplete data, so continue reading lines
                        Err(None) => ()
                    }
                },

                // Not valid Base64, or not yet, since a line can end part way through a group of 4 characters.
                // Continue reading lines; a blank line discards the input.
                Err(_) => ()
            }
        }

        // no_prompt stops after the first transaction
        if no_prompt {
            println!("");
            break;
        }
    }
}

impl std::fmt::Display for Pubkey
{
    fn fmt(
        &self,
        f : &mut std::fmt::Formatter
    ) -> std::fmt::Result
    {
        write!(f, "{}", bs58::encode(self.0).into_string())
    }
}

impl std::fmt::Display for Address
{
    fn fmt(
        &self,
        f : &mut std::fmt::Formatter
    ) -> std::fmt::Result
    {
        write!(f, "{}", bs58::encode(self.0).into_string())
    }
}

impl AccountAddress
{
    // Returns true if this is known to be address
    fn is(
        &self,
        address : &Address
    ) -> bool
    {
        match self {
            AccountAddress::Known(a) => a == address,
            AccountAddress::Lookup(..) => false
        }
    }
}

impl std::fmt::Display for AccountAddress
{
    fn fmt(
        &self,
        f : &mut std::fmt::Formatter
    ) -> std::fmt::Result
    {
        match self {
            AccountAddress::Known(address) => write!(f, "{}", address),
            AccountAddress::Lookup(table, index) => write!(f, "UNKNOWN: entry {} of lookup table {}", index, table)
        }
    }
}
