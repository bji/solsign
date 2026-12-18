// Integration tests of solsign.  Each test runs the whole program, as a user would, and checks everything that it
// prints, and its exit status.  See README.md in this directory for how to run these and how to write more.
//
// This is an ordinary program rather than a set of #[test] functions (see [[test]] in Cargo.toml), so that each case
// file is a test of its own.

#![cfg_attr(not(unix), allow(unused))]

#[cfg(not(unix))]
fn main()
{
    println!("The integration tests need a Unix-like system, for its terminals; skipping them");
}

#[cfg(unix)]
fn main()
{
    unix::main()
}

#[cfg(unix)]
mod unix
{
    use ed25519_dalek::Signer;
    use sha2::Digest;
    use std::collections::BTreeMap;
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, ExitStatus, Stdio};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    // The program to test, as built by cargo
    const SOLSIGN : &str = env!("CARGO_BIN_EXE_solsign");

    // How long any one run of solsign can take before it is considered to be stuck
    const TIMEOUT : Duration = Duration::from_secs(30);

    // The limit on locked memory below which solsign prints a warning; see protect_memory in main.rs
    const REQUIRED_MEMLOCK : libc::rlim_t = 8 * 1024 * 1024;

    // Held while creating a child process, so that no child inherits the terminal of another
    static SPAWN_LOCK : Mutex<()> = Mutex::new(());

    // What all tests of this run have in common
    struct Run
    {
        // Every key is computed from this, so that a run can be repeated with the same keys.  It is different for each
        // run unless the --seed option is given.
        seed : String,

        // Holds a directory for each test, with its key files.  Deleted when all tests are done.
        directory : PathBuf,

        // Change what case files expect to what actually happened
        update : bool,

        // Print the actual input and output of each test, without replacing any values by their names
        show : bool
    }

    static RUN : OnceLock<Run> = OnceLock::new();

    fn run() -> &'static Run
    {
        RUN.get().unwrap()
    }

    // Case files -----------------------------------------------------------------------------------------------------

    // A test read from a case file
    struct Case
    {
        path : PathBuf,

        // Everything before the first section: comments and settings, exactly as in the file
        header : String,

        // The sections, as (name, contents), exactly as in the file
        sections : Vec<(String, String)>
    }

    impl Case
    {
        fn read(path : &Path) -> Result<Case, String>
        {
            let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
            let mut case = Case { path : path.to_path_buf(), header : String::new(), sections : vec![] };
            for line in text.split_inclusive('\n') {
                if let Some(name) = line.strip_prefix("--- ") {
                    case.sections.push((name.trim().to_string(), String::new()));
                }
                else if let Some((_, contents)) = case.sections.last_mut() {
                    contents.push_str(line);
                }
                else {
                    case.header.push_str(line);
                }
            }
            Ok(case)
        }

        fn write(&self) -> Result<(), String>
        {
            let mut text = self.header.clone();
            for (name, contents) in &self.sections {
                text.push_str(&format!("--- {}\n{}", name, contents));
            }
            std::fs::write(&self.path, text).map_err(|e| e.to_string())
        }

        fn arguments(&self) -> Vec<&str>
        {
            self.setting("arguments").unwrap_or("").split_whitespace().collect()
        }

        fn setting(
            &self,
            name : &str
        ) -> Option<&str>
        {
            self.header.lines().find_map(|l| l.strip_prefix(name)?.strip_prefix(':')).map(|v| v.trim())
        }

        // Returns (NAME, contents) of every section whose name is kind followed by NAME
        fn sections_of_kind<'a>(
            &'a self,
            kind : &'a str
        ) -> impl Iterator<Item = (&'a str, &'a str)>
        {
            self.sections.iter().filter_map(move |(n, c)| Some((n.strip_prefix(kind)?.strip_prefix(' ')?, c.as_str())))
        }

        fn section(
            &self,
            name : &str
        ) -> Option<&str>
        {
            self.sections.iter().find(|(n, _)| n == name).map(|(_, contents)| contents.as_str())
        }
    }

    // Values that case files refer to by name -----------------------------------------------------------------------

    // A transaction, or other bytes, that a case file describes
    struct NamedBytes
    {
        name : String,
        bytes : Vec<u8>,

        // For a transaction, what its signatures are of
        message : Option<Vec<u8>>
    }

    // The values which names in a case file stand for.  Most are different each time that the tests are run.
    struct Values
    {
        // Included in what keys are computed from, so that every test has its own
        case_name : String,

        // Where solsign is run, which is also where its key files are
        directory : PathBuf,

        // Addresses that the case file gives the value of, rather than only a name
        given : BTreeMap<String, [u8; 32]>,

        // Every address that has been referred to
        addresses : std::cell::RefCell<BTreeMap<String, [u8; 32]>>,

        named_bytes : Vec<NamedBytes>
    }

    // Encodes a count in the way that Solana does
    fn compact_u16(mut value : usize) -> Vec<u8>
    {
        let mut bytes = vec![];
        while value > 0x7f {
            bytes.push((value as u8) | 0x80);
            value >>= 7;
        }
        bytes.push(value as u8);
        bytes
    }

    // Splits a list in which commas separate items.  An empty list has no items.
    fn list(text : &str) -> Vec<&str>
    {
        text.split(',').map(|i| i.trim()).filter(|i| i.len() > 0).collect()
    }

    // Splits text of the form (LIST) REST
    fn parenthesized(text : &str) -> (Vec<&str>, &str)
    {
        let (inside, rest) = text
            .trim()
            .strip_prefix('(')
            .and_then(|t| t.split_once(')'))
            .unwrap_or_else(|| panic!("expected (...) but got: {}", text));
        (list(inside), rest.trim())
    }

    impl Values
    {
        // Creates the values for case, and the key files that it uses
        fn new(case : &Case) -> Result<Values, String>
        {
            static COUNT : AtomicUsize = AtomicUsize::new(0);

            let case_name = case.path.file_stem().unwrap().to_string_lossy().into_owned();
            let number = COUNT.fetch_add(1, Ordering::Relaxed);
            let directory = run().directory.join(format!("{}-{}", case_name, number));
            std::fs::create_dir_all(&directory).map_err(|e| e.to_string())?;

            let mut values = Values {
                case_name,
                directory,
                given : BTreeMap::new(),
                addresses : Default::default(),
                named_bytes : vec![]
            };

            values.given.insert("SYSTEM_PROGRAM".to_string(), [0; 32]);
            for line in case.section("addresses").unwrap_or("").lines() {
                let (name, address) = line.split_once(' ').expect("expected NAME ADDRESS");
                let address = bs58::decode(address.trim()).into_vec().expect("invalid address");
                values.given.insert(name.to_string(), address.try_into().expect("invalid address"));
                values.address(name);
            }

            for (section, contents) in &case.sections {
                if let Some(name) = section.strip_prefix("transaction ") {
                    let (bytes, message) = values.build_transaction(contents);
                    values.named_bytes.push(NamedBytes { name : name.to_string(), bytes, message : Some(message) });
                }
                else if let Some(name) = section.strip_prefix("bytes ") {
                    let bytes = values.build_bytes(contents);
                    values.named_bytes.push(NamedBytes { name : name.to_string(), bytes, message : None });
                }
            }

            // Arguments such as PAYER.json are ordinary files holding the key of that name
            for argument in case.arguments() {
                if let Some(name) = argument.strip_suffix(".json") {
                    if name.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || (b == b'_')) {
                        let contents = format!("[PRIVATE_KEY_OF_{},PUBLIC_KEY_OF_{}]", name, name);
                        values.write_file(argument, &values.expand(&contents))?;
                    }
                }
            }
            for (name, contents) in case.sections_of_kind("key file") {
                values.write_file(name, &values.expand(contents))?;
            }

            Ok(values)
        }

        fn write_file(
            &self,
            name : &str,
            contents : &[u8]
        ) -> Result<(), String>
        {
            std::fs::write(self.directory.join(name), contents).map_err(|e| format!("cannot write {}: {}", name, e))
        }

        // Returns the key that name stands for
        fn key(
            &self,
            name : &str
        ) -> ed25519_dalek::SigningKey
        {
            assert!(!self.given.contains_key(name), "the key of {} is not known", name);
            let valid = name.starts_with(|c : char| c.is_ascii_uppercase()) &&
                name.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || (b == b'_'));
            assert!(valid, "invalid name: {}", name);
            let text = format!("{}/{}/{}", run().seed, self.case_name, name);
            ed25519_dalek::SigningKey::from_bytes(&sha2::Sha256::digest(text.as_bytes()).into())
        }

        // Returns the address that name stands for.  Unless it is given, this is the public key of the key of that
        // name.
        fn address(
            &self,
            name : &str
        ) -> [u8; 32]
        {
            let address = match self.given.get(name) {
                Some(address) => *address,
                None => self.key(name).verifying_key().to_bytes()
            };
            self.addresses.borrow_mut().insert(name.to_string(), address);
            address
        }

        fn name_of_address(
            &self,
            address : &[u8]
        ) -> Option<String>
        {
            self.addresses.borrow().iter().find(|(_, a)| a.as_slice() == address).map(|(name, _)| name.clone())
        }

        fn find_bytes(
            &self,
            name : &str
        ) -> Option<&NamedBytes>
        {
            self.named_bytes.iter().find(|n| n.name == name)
        }

        // Builds a transaction from its description, which README.md describes.  Returns all of it, and its message.
        fn build_transaction(
            &self,
            description : &str
        ) -> (Vec<u8>, Vec<u8>)
        {
            let description = String::from_utf8(self.expand(description)).expect("not text");
            let lines : Vec<(&str, &str)> = description
                .lines()
                .filter(|l| !l.starts_with('#'))
                .map(|l| l.split_once(':').unwrap_or_else(|| panic!("no : in line: {}", l)))
                .map(|(what, value)| (what, value.trim()))
                .collect();
            const KNOWN : [&str; 9] = [
                "version", "signers", "read only signers", "writable", "read only", "blockhash", "instruction",
                "lookup table", "signatures"
            ];
            for (what, _) in &lines {
                assert!(KNOWN.contains(what), "unknown part of a transaction: {}", what);
            }
            let find = |what : &str| lines.iter().find(|(w, _)| *w == what).map(|(_, value)| *value);
            let names = |what : &str| list(find(what).unwrap_or(""));

            let signers = [names("signers"), names("read only signers")].concat();
            let addresses = [signers.clone(), names("writable"), names("read only")].concat();

            // An address is referred to by its place in the list.  Anything can also be given as a number, which is how
            // to refer to what is looked up, or does not exist.
            let index = |name : &str| -> u8 {
                name.parse().ok().or(addresses.iter().position(|a| *a == name).map(|i| i as u8)).unwrap_or_else(|| {
                    panic!("{} is not an address of the transaction", name)
                })
            };

            let mut message = vec![];
            if let Some(version) = find("version") {
                message.push(0x80 | version.parse::<u8>().expect("invalid version"));
            }
            message.push(signers.len() as u8);
            message.push(names("read only signers").len() as u8);
            message.push(names("read only").len() as u8);
            message.extend(compact_u16(addresses.len()));
            addresses.iter().for_each(|a| message.extend(self.address(a)));
            message.extend(match find("blockhash") {
                Some("none") => [0; 32],
                name => self.address(name.unwrap_or("RECENT_BLOCKHASH"))
            });

            let instructions : Vec<&str> =
                lines.iter().filter(|(what, _)| *what == "instruction").map(|(_, value)| *value).collect();
            message.extend(compact_u16(instructions.len()));
            for instruction in instructions {
                let (program, rest) = instruction.split_once(' ').expect("expected PROGRAM (ACCOUNTS) DATA");
                let (accounts, data) = parenthesized(rest);
                let data = self.build_bytes(data);
                message.push(index(program));
                message.extend(compact_u16(accounts.len()));
                message.extend(accounts.iter().map(|a| index(a)));
                message.extend(compact_u16(data.len()));
                message.extend(data);
            }

            if find("version").is_some() {
                let tables : Vec<&str> =
                    lines.iter().filter(|(what, _)| *what == "lookup table").map(|(_, value)| *value).collect();
                message.extend(compact_u16(tables.len()));
                for table in tables {
                    let (name, rest) = table.split_once(' ').expect("expected TABLE (WRITABLE) (READ ONLY)");
                    let (writable, rest) = parenthesized(rest);
                    let (read_only, _) = parenthesized(rest);
                    message.extend(self.address(name));
                    for entries in [writable, read_only] {
                        message.extend(compact_u16(entries.len()));
                        message.extend(entries.iter().map(|e| e.parse::<u8>().expect("invalid table entry")));
                    }
                }
            }

            // Each signature is none, or the name of the key that signed, or NAME of OTHER for a signature of another
            // transaction, or garbage
            let signatures = match find("signatures") {
                Some(signatures) => list(signatures),
                None => vec!["none"; signers.len()]
            };
            let mut transaction = compact_u16(signatures.len());
            for signature in signatures {
                transaction.extend(match (signature, signature.split_once(" of ")) {
                    ("none", _) => [0; 64],
                    ("garbage", _) => [0xff; 64],
                    (_, Some((name, other))) => {
                        let other = self.find_bytes(other).and_then(|o| o.message.as_ref());
                        self.key(name).sign(other.expect("signature of an unknown transaction")).to_bytes()
                    },
                    (name, None) => self.key(name).sign(&message).to_bytes()
                });
            }
            transaction.extend(&message);
            (transaction, message)
        }

        // Builds bytes from a description of them: hexadecimal bytes, names of addresses, and names of transactions,
        // with whitespace between.  A # begins a comment.
        fn build_bytes(
            &self,
            description : &str
        ) -> Vec<u8>
        {
            let description = String::from_utf8(self.expand(description)).expect("not text");
            let mut bytes = vec![];
            for item in description.lines().flat_map(|l| l.split('#').next().unwrap().split_whitespace()) {
                match (item.len(), u8::from_str_radix(item, 16), self.find_bytes(item)) {
                    (2, Ok(byte), _) => bytes.push(byte),
                    (_, _, Some(named)) => bytes.extend(&named.bytes),
                    _ => bytes.extend(self.address(item))
                }
            }
            bytes
        }

        // Returns the text that a name in input, or in a key file, stands for
        fn text_of(
            &self,
            name : &str
        ) -> Option<String>
        {
            let bytes_of = |name| {
                let named = self.find_bytes(name).unwrap_or_else(|| panic!("{} is not defined", name));
                named.bytes.as_slice()
            };
            let numbers = |bytes : [u8; 32]| bytes.map(|b| b.to_string()).join(",");

            if let Some(name) = name.strip_prefix("BASE64_OF_") {
                Some(base64::encode(bytes_of(name)))
            }
            else if let Some(name) = name.strip_prefix("BASE58_OF_") {
                Some(bs58::encode(bytes_of(name)).into_string())
            }
            else if let Some(name) = name.strip_prefix("PRIVATE_KEY_OF_") {
                Some(numbers(self.key(name).to_bytes()))
            }
            else {
                name.strip_prefix("PUBLIC_KEY_OF_").map(|name| numbers(self.address(name)))
            }
        }

        // Converts text from a case file into the bytes that it stands for, as README.md describes
        fn expand(
            &self,
            text : &str
        ) -> Vec<u8>
        {
            let mut bytes = vec![];
            let mut rest = text;
            while let Some(c) = rest.chars().next() {
                let length =
                    rest.bytes().take_while(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || (*b == b'_')).count();
                if length > 0 {
                    let (name, after) = rest.split_at(length);
                    bytes.extend(self.text_of(name).unwrap_or(name.to_string()).as_bytes());
                    rest = after;
                    continue;
                }
                rest = &rest[c.len_utf8()..];
                if c == '\\' {
                    let e = rest.chars().next().expect("text ends with \\");
                    rest = &rest[e.len_utf8()..];
                    match e {
                        'r' => bytes.push(b'\r'),
                        'n' => bytes.push(b'\n'),
                        't' => bytes.push(b'\t'),
                        '\\' => bytes.push(b'\\'),
                        'x' => {
                            bytes.push(u8::from_str_radix(&rest[..2], 16).expect("invalid \\x"));
                            rest = &rest[2..];
                        },
                        'c' => rest = rest.strip_prefix('\n').expect("\\c is not at the end of a line"),
                        _ => panic!("unknown escape \\{}", e)
                    }
                }
                else if c == '{' {
                    let (inside, after) = rest.split_once('}').expect("{ without }");
                    bytes.extend(self.expand_braces(inside));
                    rest = after;
                }
                else {
                    bytes.extend(c.to_string().as_bytes());
                }
            }
            bytes
        }

        // Converts what is within { and }
        fn expand_braces(
            &self,
            inside : &str
        ) -> Vec<u8>
        {
            // {TEXT*COUNT}
            if let Some((text, count)) = inside.rsplit_once('*') {
                return self.expand(text).repeat(count.parse().expect("invalid count"));
            }

            // {NAME OPERATION ARGUMENT}
            let parts : Vec<&str> = inside.splitn(3, ' ').collect();
            let [name, operation, argument] = parts[..] else { panic!("invalid {{{}}}", inside) };
            let text = self.text_of(name).unwrap_or_else(|| panic!("unknown name: {}", name));
            match operation {
                "first" => text.as_bytes()[..argument.parse().expect("invalid count")].to_vec(),
                "wrap" => {
                    let (width, separator) = argument.split_once(' ').unwrap_or((argument, "\\n"));
                    let lines : Vec<&[u8]> = text.as_bytes().chunks(width.parse().expect("invalid width")).collect();
                    lines.join(self.expand(separator).as_slice())
                },
                "separate" => {
                    let numbers : Vec<&[u8]> = text.split(',').map(|n| n.as_bytes()).collect();
                    numbers.join(self.expand(argument).as_slice())
                },
                _ => panic!("unknown operation: {}", operation)
            }
        }

        // Replaces the values in output of solsign by their names, so that it does not depend on what keys were used.
        // Any value that should not be there has no name and so is not replaced; then output is not as expected.
        fn replace_by_names(
            &self,
            output : &[u8]
        ) -> Result<Vec<u8>, String>
        {
            // Input can have bytes that are not text, but output does not
            let output = String::from_utf8(output.to_vec()).map_err(|_| "output is not text".to_string())?;
            let output = self.sort_needed_by_name(&output)?;

            let mut names = BTreeMap::<String, String>::new();

            for (name, address) in self.addresses.borrow().iter() {
                names.insert(bs58::encode(address).into_string(), name.clone());
            }

            // Input is shown by the terminal as it is typed
            for named in &self.named_bytes {
                names.insert(base64::encode(&named.bytes), format!("BASE64_OF_{}", named.name));
            }

            // check_signatures has checked that every signature is valid, so it is enough to see which there are
            for (transaction, _) in find_transactions(&output)? {
                let (signatures, message) = split_transaction(&transaction);
                let Some(named) = self.named_bytes.iter().find(|n| n.message.as_deref() == Some(message)) else {
                    continue
                };
                let mut signed_by = vec![];
                for (signature, address) in signatures.iter().zip(signer_addresses(message)) {
                    if signature.iter().any(|b| *b != 0) {
                        let name = self.name_of_address(address).ok_or("a signer has no name")?;
                        names.insert(
                            bs58::encode(signature).into_string(),
                            format!("SIGNATURE_OF_{}_BY_{}", named.name, name)
                        );
                        signed_by.push(name);
                    }
                }
                names.insert(base64::encode(&transaction), if signed_by.len() == 0 {
                    format!("BASE64_OF_{}_UNSIGNED", named.name)
                }
                else {
                    format!("BASE64_OF_{}_SIGNED_BY_{}", named.name, signed_by.join("_AND_"))
                });
            }

            let mut replaced = String::new();
            let mut rest = output.as_str();
            while rest.len() > 0 {
                let is_word = |c : char| c.is_ascii_alphanumeric() || "+/=".contains(c);
                let length = rest.find(|c| !is_word(c)).unwrap_or(rest.len());
                let (word, after) = rest.split_at(length);
                replaced.push_str(names.get(word).map_or(word, |n| n.as_str()));
                let length = after.find(is_word).unwrap_or(after.len());
                replaced.push_str(&after[..length]);
                rest = &after[length..];
            }
            Ok(replaced.into_bytes())
        }

        // solsign lists the public keys that still need to sign in order, which is a different order for each set of
        // keys.  So check that order here, and then put them in the order of their names.  In a batch of several
        // transactions, they are listed under the number of each transaction, and each of those lists is sorted.
        fn sort_needed_by_name(
            &self,
            output : &str
        ) -> Result<String, String>
        {
            const START : &str = "  Pubkeys still needed to sign:";
            let mut lines : Vec<String> = output.split('\n').map(|l| l.to_string()).collect();
            let mut i = 0;
            while i < lines.len() {
                if lines[i] != START {
                    i += 1;
                    continue;
                }
                i += 1;
                // The list ends at the next heading, which is indented by two spaces; each part of it is the indexes
                // of the lines of one transaction's public keys
                let mut parts : Vec<Vec<usize>> = vec![vec![]];
                while (i < lines.len()) && !(lines[i].starts_with("  ") && !lines[i].starts_with("   ")) {
                    if lines[i].trim().starts_with("Transaction ") {
                        parts.push(vec![]);
                    }
                    else if lines[i].len() > 0 {
                        parts.last_mut().unwrap().push(i);
                    }
                    i += 1;
                }
                if i == lines.len() {
                    return Err("no transaction after public keys needed".to_string());
                }
                for part in parts {
                    let mut needed : Vec<String> = part.iter().map(|j| lines[*j].clone()).collect();
                    if !needed.is_sorted() {
                        return Err("the public keys that still need to sign are not in order".to_string());
                    }
                    needed
                        .sort_by_key(|l| bs58::decode(l.trim()).into_vec().ok().and_then(|a| self.name_of_address(&a)));
                    for (j, line) in part.into_iter().zip(needed) {
                        lines[j] = line;
                    }
                }
            }
            Ok(lines.join("\n"))
        }
    }

    // Comparing output -----------------------------------------------------------------------------------------------

    // Converts output of the program into the form in which case files hold it, in which everything is visible
    fn escape(bytes : &[u8]) -> String
    {
        let mut text = String::new();
        for line in String::from_utf8_lossy(bytes).split_inclusive('\n') {
            let (line, newline) = line.strip_suffix('\n').map_or((line, "\\c\n"), |l| (l, "\n"));
            let visible = line.trim_end_matches(' ');
            for c in visible.chars() {
                match c {
                    '\\' => text.push_str("\\\\"),
                    c if c.is_ascii_control() => text.push_str(&format!("\\x{:02x}", c as u32)),
                    c => text.push(c)
                }
            }
            // Spaces at the end of a line would be easy to lose when editing
            text.push_str(&"\\x20".repeat(line.len() - visible.len()));
            text.push_str(newline);
        }
        text
    }

    // Returns true if line is as expected, in which each * stands for any text.  This is for the parts of messages that
    // come from the operating system, and so are not the same everywhere.
    fn line_matches(
        expected : &str,
        line : &str
    ) -> bool
    {
        match expected.split_once('*') {
            None => expected == line,
            Some((before, after)) => line.strip_prefix(before).map_or(false, |rest| {
                (0..=rest.len()).filter(|i| rest.is_char_boundary(*i)).any(|i| line_matches(after, &rest[i..]))
            })
        }
    }

    // Returns a description of the first difference between expected and actual output, or None if they match
    fn difference(
        what : &str,
        expected : &str,
        actual : &str
    ) -> Option<String>
    {
        let (mut e, mut a) = (expected.lines(), actual.lines());
        for number in 1.. {
            match (e.next(), a.next()) {
                (None, None) => return None,
                (Some(e), Some(a)) if line_matches(e, a) => (),
                (e, a) => {
                    return Some(format!(
                        "{} differs at line {}\n      expected: {}\n      actual:   {}",
                        what,
                        number,
                        e.unwrap_or("(end of output)"),
                        a.unwrap_or("(end of output)")
                    ))
                }
            }
        }
        None
    }

    // Running solsign ------------------------------------------------------------------------------------------------

    // Everything that a run of solsign produced
    struct Outcome
    {
        status : String,
        stdout : Vec<u8>,
        stderr : Vec<u8>,

        // What was shown on the terminal, if there was one
        screen : Vec<u8>
    }

    fn describe_status(status : ExitStatus) -> String
    {
        match status.code() {
            Some(code) => code.to_string(),
            None => format!("signal {}", status.signal().unwrap_or(0))
        }
    }

    fn check(result : libc::c_int) -> std::io::Result<()>
    {
        if result == -1 {
            Err(std::io::Error::last_os_error())
        }
        else {
            Ok(())
        }
    }

    fn memlock_limit() -> libc::rlimit
    {
        let mut limit = libc::rlimit { rlim_cur : 0, rlim_max : 0 };
        check(unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) }).expect("getrlimit failed");
        limit
    }

    // Returns a command that runs solsign in directory.  It is in a session of its own, and so has no terminal other
    // than that at the file descriptor terminal, if given.
    fn solsign_command(
        directory : &Path,
        args : &[&str],
        memlock : Option<libc::rlim_t>,
        terminal : Option<i32>
    ) -> Command
    {
        let mut command = Command::new(SOLSIGN);
        command.args(args).current_dir(directory);
        unsafe {
            command.pre_exec(move || {
                check(libc::setsid())?;
                // A program that a shell runs in the background ignores Ctrl-C, as do the programs that it runs.  If
                // the tests are run like that, solsign must not be affected.
                libc::signal(libc::SIGINT, libc::SIG_DFL);
                if let Some(terminal) = terminal {
                    check(libc::ioctl(terminal, libc::TIOCSCTTY as _, 0))?;
                }
                if let Some(limit) = memlock {
                    check(libc::setrlimit(libc::RLIMIT_MEMLOCK, &libc::rlimit { rlim_cur : limit, rlim_max : limit }))?;
                }
                Ok(())
            });
        }
        command
    }

    // Writes input to stdin of child, and collects its stdout and stderr, all at the same time.  Whichever of these are
    // not pipes are ignored.  The returned function waits for this to finish.
    fn transfer(
        child : &mut Child,
        input : Vec<u8>
    ) -> impl FnOnce() -> (Vec<u8>, Vec<u8>)
    {
        fn collect<R : Read + Send + 'static>(from : Option<R>) -> std::thread::JoinHandle<Vec<u8>>
        {
            std::thread::spawn(move || {
                let mut bytes = vec![];
                if let Some(mut from) = from {
                    from.read_to_end(&mut bytes).expect("failed to read output");
                }
                bytes
            })
        }

        let stdin = child.stdin.take();
        let writer = std::thread::spawn(move || {
            if let Some(mut stdin) = stdin {
                // This fails if solsign exits without having read it all, which is not necessarily wrong
                let _ = stdin.write_all(&input);
            }
        });
        let (stdout, stderr) = (collect(child.stdout.take()), collect(child.stderr.take()));

        move || {
            writer.join().unwrap();
            (stdout.join().unwrap(), stderr.join().unwrap())
        }
    }

    fn wait(
        child : &mut Child,
        start : Instant
    ) -> Result<ExitStatus, String>
    {
        loop {
            if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
                return Ok(status);
            }
            if start.elapsed() > TIMEOUT {
                let _ = child.kill();
                let _ = child.wait();
                return Err("solsign did not exit".to_string());
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    // Runs solsign without a terminal, giving it input on stdin
    fn run_without_terminal(
        directory : &Path,
        args : &[&str],
        memlock : Option<libc::rlim_t>,
        input : Vec<u8>
    ) -> Result<Outcome, String>
    {
        let mut child = {
            let _lock = SPAWN_LOCK.lock().unwrap();
            solsign_command(directory, args, memlock, None)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| format!("failed to run solsign: {}", e))?
        };
        let finish = transfer(&mut child, input);
        let status = wait(&mut child, Instant::now())?;
        let (stdout, stderr) = finish();
        Ok(Outcome { status : describe_status(status), stdout, stderr, screen : vec![] })
    }

    // Both ends of a pseudo-terminal, and what has been shown on it
    struct Terminal
    {
        // The end used by whoever is looking at the screen and typing
        user : std::fs::File,

        // The end used by programs.  This is kept open here too, so that the terminal outlives solsign.
        program : OwnedFd,

        screen : Vec<u8>,

        // How much of screen has been matched by "wait" steps
        matched : usize
    }

    impl Terminal
    {
        fn new() -> Result<Terminal, String>
        {
            let (mut user, mut program) = (-1, -1);
            let none = std::ptr::null_mut();
            check(unsafe { libc::openpty(&mut user, &mut program, none, none as _, none as _) })
                .map_err(|e| format!("failed to create terminal: {}", e))?;
            for fd in [user, program] {
                check(unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) }).map_err(|e| e.to_string())?;
            }
            check(unsafe { libc::fcntl(user, libc::F_SETFL, libc::O_NONBLOCK) }).map_err(|e| e.to_string())?;
            Ok(unsafe {
                Terminal {
                    user : std::fs::File::from_raw_fd(user),
                    program : OwnedFd::from_raw_fd(program),
                    screen : vec![],
                    matched : 0
                }
            })
        }

        // Adds whatever has been newly shown to screen
        fn update(&mut self)
        {
            let mut buf = [0_u8; 4096];
            while let Ok(count) = self.user.read(&mut buf) {
                if count == 0 {
                    break;
                }
                self.screen.extend_from_slice(&buf[..count]);
            }
        }

        fn attributes(&self) -> libc::termios
        {
            let mut attributes = std::mem::MaybeUninit::uninit();
            unsafe {
                check(libc::tcgetattr(self.program.as_raw_fd(), attributes.as_mut_ptr())).expect("tcgetattr failed");
                attributes.assume_init()
            }
        }

        // Returns true if the terminal shows what is typed
        fn echoes(&self) -> bool
        {
            (self.attributes().c_lflag & libc::ECHO) != 0
        }

        // Waits until condition is true
        fn wait_until(
            &mut self,
            what : &str,
            start : Instant,
            condition : impl Fn(&mut Terminal) -> bool
        ) -> Result<(), String>
        {
            loop {
                self.update();
                if condition(self) {
                    return Ok(());
                }
                if start.elapsed() > TIMEOUT {
                    return Err(format!("gave up waiting for {}; screen:\n{}", what, escape(&self.screen)));
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        }

        // Returns what has been typed but not read by any program
        fn unread(&self) -> Vec<u8>
        {
            let fd = self.program.as_raw_fd();
            let mut attributes = self.attributes();
            attributes.c_lflag &= !libc::ICANON;
            attributes.c_cc[libc::VMIN] = 0;
            attributes.c_cc[libc::VTIME] = 2;
            let mut buf = [0_u8; 4096];
            unsafe {
                check(libc::tcsetattr(fd, libc::TCSANOW, &attributes)).expect("tcsetattr failed");
                let count = libc::read(fd, buf.as_mut_ptr() as _, buf.len());
                buf[..(count.max(0) as usize)].to_vec()
            }
        }
    }

    // Runs solsign with a terminal, doing each of the steps of session in order:
    //
    //    wait TEXT       Wait for TEXT to be shown, after whatever earlier waits matched
    //    type TEXT       Type TEXT and press ENTER, checking that the terminal shows what is typed
    //    secret TEXT     Type TEXT and press ENTER, checking that the terminal does not show what is typed
    //    keys TEXT       Like secret, but without pressing ENTER
    //    end             Press Ctrl-D where typing is shown, which ends stdin
    //    kill            Kill solsign, and check that nothing typed so far is left for another program to read
    //    protected       Check that solsign's memory is protected (does nothing but on Linux)
    //
    // If input is given, then stdin is a pipe with that input, rather than the terminal.  stdout and stderr are the
    // terminal, unless redirected, in which case they are pipes.
    fn run_with_terminal(
        values : &Values,
        args : &[&str],
        memlock : Option<libc::rlim_t>,
        input : Option<Vec<u8>>,
        session : &str,
        redirected : bool
    ) -> Result<Outcome, String>
    {
        let (mut terminal, mut child) = {
            let _lock = SPAWN_LOCK.lock().unwrap();
            let terminal = Terminal::new()?;
            let program_end = || Stdio::from(terminal.program.try_clone().expect("dup failed"));
            let output = || if redirected { Stdio::piped() } else { program_end() };
            // pre_exec runs after stdin, stdout, and stderr are set, and before the original is closed
            let child = solsign_command(&values.directory, args, memlock, Some(terminal.program.as_raw_fd()))
                .stdin(if input.is_some() { Stdio::piped() } else { program_end() })
                .stdout(output())
                .stderr(output())
                .spawn()
                .map_err(|e| format!("failed to run solsign: {}", e))?;
            (terminal, child)
        };
        let finish = transfer(&mut child, input.unwrap_or(vec![]));
        let start = Instant::now();

        let mut killed = false;
        let mut steps = || -> Result<(), String> {
            for line in session.lines() {
                let (step, text) = line.split_once(' ').unwrap_or((line, ""));
                let bytes = values.expand(text);
                match step {
                    "wait" => terminal.wait_until(line, start, |t| {
                        let found = t.screen[t.matched..].windows(bytes.len()).position(|w| w == bytes);
                        t.matched += found.map_or(0, |i| i + bytes.len());
                        found.is_some()
                    })?,
                    "type" | "end" => {
                        terminal.wait_until("typing to be shown", start, |t| t.echoes())?;
                        let ending : &[u8] = if step == "end" { b"\x04" } else { b"\n" };
                        terminal.user.write_all(&[&bytes, ending].concat()).map_err(|e| e.to_string())?;
                    },
                    "secret" | "keys" => {
                        terminal.wait_until("typing to be hidden", start, |t| !t.echoes())?;
                        let ending : &[u8] = if step == "keys" { b"" } else { b"\n" };
                        terminal.user.write_all(&[&bytes, ending].concat()).map_err(|e| e.to_string())?;
                    },
                    "kill" => {
                        // Give solsign time to read what was typed
                        std::thread::sleep(Duration::from_millis(200));
                        child.kill().map_err(|e| e.to_string())?;
                        child.wait().map_err(|e| e.to_string())?;
                        killed = true;
                        let unread = terminal.unread();
                        if unread.len() > 0 {
                            return Err(format!("typed text was left for other programs: {}", escape(&unread)));
                        }
                    },
                    "protected" => check_protected(child.id())?,
                    _ => return Err(format!("unknown step: {}", line))
                }
            }
            Ok(())
        };

        if let Err(e) = steps() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }

        // Keep reading the screen while waiting, or solsign could get stuck writing to it
        let status = loop {
            terminal.update();
            if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
                break status;
            }
            if start.elapsed() > TIMEOUT {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("solsign did not exit; screen:\n{}", escape(&terminal.screen)));
            }
            std::thread::sleep(Duration::from_millis(1));
        };
        terminal.update();

        // However solsign ended, unless it had no chance to do anything about it, typing must be shown again
        if !killed && !terminal.echoes() {
            return Err("the terminal was left not showing what is typed".to_string());
        }

        let (stdout, stderr) = finish();

        // Terminals show each newline as a carriage return and a newline
        let screen = String::from_utf8_lossy(&terminal.screen).replace("\r\n", "\n").into_bytes();

        Ok(Outcome { status : describe_status(status), stdout, stderr, screen })
    }

    // Checks that the memory of the process pid cannot be read by other programs, swapped to disk, or written to a file
    #[cfg(target_os = "linux")]
    fn check_protected(pid : u32) -> Result<(), String>
    {
        let read = |name : &str| std::fs::read_to_string(format!("/proc/{}/{}", pid, name)).map_err(|e| e.to_string());

        // The superuser can read anything
        if (unsafe { libc::geteuid() } != 0) && std::fs::File::open(format!("/proc/{}/mem", pid)).is_ok() {
            return Err("memory can be read by other programs".to_string());
        }

        let locked = read("status")?
            .lines()
            .find_map(|l| l.strip_prefix("VmLck:")?.trim().strip_suffix(" kB")?.parse::<u64>().ok())
            .ok_or("cannot tell how much memory is locked")?;
        if (locked == 0) && (memlock_limit().rlim_cur >= REQUIRED_MEMLOCK) {
            return Err("memory is not locked".to_string());
        }

        match read("limits")?.lines().find(|l| l.starts_with("Max core file size")) {
            Some(l) if l.split_whitespace().nth(4) == Some("0") => Ok(()),
            _ => Err("core dumps are not disabled".to_string())
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn check_protected(_pid : u32) -> Result<(), String>
    {
        Ok(())
    }

    // Checking what solsign produced ---------------------------------------------------------------------------------

    // Returns the transactions in output, as (bytes, true if solsign said that it is complete).  Also checks that the
    // signatures printed after them are those of the complete ones, in the same order.
    fn find_transactions(output : &str) -> Result<Vec<(Vec<u8>, bool)>, String>
    {
        let lines : Vec<&str> = output.lines().collect();
        let mut found = vec![];
        let mut i = 0;
        while i < lines.len() {
            // Whether the transactions under a heading are all complete, all not, or some of each (None)
            let complete = match lines[i] {
                "  Transaction is complete:" | "  Transactions are complete:" => Some(true),
                "  Partially signed transaction:" | "  Partially signed transactions:" => Some(false),
                line if line.starts_with("  Signed transactions, with ") => None,
                _ => {
                    i += 1;
                    continue;
                }
            };
            // The transactions, each after a blank line
            let mut transactions = vec![];
            i += 1;
            while (i + 1 < lines.len()) && (lines[i] == "") && !lines[i + 1].starts_with(' ') {
                transactions.push(base64::decode(lines[i + 1]).map_err(|_| "output is not Base64".to_string())?);
                i += 2;
            }
            if transactions.len() == 0 {
                return Err("no transaction follows its heading".to_string());
            }
            // Then the signature of each, if any is complete
            let mut signatures = vec![];
            if (i + 1 < lines.len()) && (lines[i] == "") && matches!(lines[i + 1], "  Signature:" | "  Signatures:") {
                i += 3;
                while (i < lines.len()) && lines[i].starts_with("   ") {
                    signatures.push(lines[i].trim());
                    i += 1;
                }
                if signatures.len() != transactions.len() {
                    return Err("there is not one signature for each transaction".to_string());
                }
            }
            else if complete != Some(false) {
                return Err("complete transactions are not followed by signatures".to_string());
            }
            for (j, transaction) in transactions.into_iter().enumerate() {
                let signature = signatures.get(j).filter(|s| !s.starts_with("None, "));
                let is_complete = complete.unwrap_or(signature.is_some());
                if is_complete != signature.is_some() {
                    return Err("a transaction's signature is not as its heading says".to_string());
                }
                if let Some(signature) = signature {
                    if **signature != bs58::encode(split_transaction(&transaction).0[0]).into_string() {
                        return Err("the signature printed is not that of the transaction".to_string());
                    }
                }
                found.push((transaction, is_complete));
            }
        }
        Ok(found)
    }

    // Splits a transaction into its signatures and message
    fn split_transaction(transaction : &[u8]) -> (Vec<&[u8]>, &[u8])
    {
        let (signatures, message) = transaction[1..].split_at(64 * (transaction[0] as usize));
        (signatures.chunks(64).collect(), message)
    }

    // Returns the addresses of the signers of a message, which are the first addresses.  These follow the version (if
    // any), the header, and a count.
    fn signer_addresses(message : &[u8]) -> impl Iterator<Item = &[u8]>
    {
        let version_length = (message[0] >> 7) as usize;
        message[(version_length + 4)..].chunks(32).take(message[version_length] as usize)
    }

    // Checks every transaction in output, without relying on what any test expects: each signature must be valid, or if
    // the transaction is not complete, absent.  So incorrect signatures are noticed even if a case expects them.
    fn check_signatures(output : &str) -> Result<(), String>
    {
        for (transaction, complete) in find_transactions(output)? {
            let (signatures, message) = split_transaction(&transaction);
            if signatures.len() != signer_addresses(message).count() {
                return Err("wrong number of signatures in output".to_string());
            }
            for (signature, address) in signatures.iter().zip(signer_addresses(message)) {
                if signature.iter().all(|b| *b == 0) {
                    if complete {
                        return Err("a complete transaction lacks a signature".to_string());
                    }
                    continue;
                }
                ed25519_dalek::VerifyingKey::from_bytes(address.try_into().unwrap())
                    .and_then(|k| k.verify_strict(message, &ed25519_dalek::Signature::from_slice(signature)?))
                    .map_err(|e| format!("invalid signature in output: {}", e))?;
            }
        }
        Ok(())
    }

    // Removes the warning that memory cannot be locked, which depends on the system that the tests are run on
    fn without_memlock_warning(stderr : Vec<u8>) -> Vec<u8>
    {
        let text = String::from_utf8_lossy(&stderr).into_owned();
        match text.find("\nWARNING: Memory cannot be locked") {
            Some(start) => {
                let length : usize = text[start..].split_inclusive('\n').take(3).map(|l| l.len()).sum();
                [&text[..start], &text[(start + length)..]].concat().into_bytes()
            },
            None => stderr
        }
    }

    // Runs the test of a case file
    fn run_case(path : &Path) -> Result<(), String>
    {
        let mut case = Case::read(path)?;

        if let Some(system) = case.setting("only on") {
            if system != std::env::consts::OS {
                return Ok(());
            }
        }

        let values = Values::new(&case)?;
        let args = case.arguments();
        let memlock = case.setting("memory lock limit").map(|v| v.parse().expect("invalid memory lock limit"));
        let redirected = case.setting("output") == Some("redirected");
        let input = case.section("stdin").map(|s| values.expand(s));

        if run().show {
            let input = input.as_deref().unwrap_or(b"");
            println!("=== {}: solsign {}", values.case_name, args.join(" "));
            println!("=== stdin\n{}", escape(&input[..input.len().min(10000)]));
        }

        let mut outcome = match case.section("session") {
            Some(session) => run_with_terminal(&values, &args, memlock, input, session, redirected)?,
            None => run_without_terminal(&values.directory, &args, memlock, input.unwrap_or(vec![]))?
        };

        if memlock.is_none() {
            outcome.stderr = without_memlock_warning(outcome.stderr);
            outcome.screen = without_memlock_warning(outcome.screen);
        }

        if run().show {
            println!("=== screen\n{}", escape(&outcome.screen));
            println!("=== stdout\n{}", escape(&outcome.stdout));
            println!("=== stderr\n{}", escape(&outcome.stderr));
        }

        for output in [&mut outcome.stdout, &mut outcome.stderr, &mut outcome.screen] {
            check_signatures(&String::from_utf8_lossy(output))?;
            *output = values.replace_by_names(output)?;
        }

        let mut actual = vec![("status", format!("{}\n", outcome.status))];
        if case.section("session").is_some() {
            actual.push(("screen", escape(&outcome.screen)));
        }
        if case.section("session").is_none() || redirected {
            actual.push(("stdout", escape(&outcome.stdout)));
            actual.push(("stderr", escape(&outcome.stderr)));
        }

        let mut differences = vec![];
        for (name, text) in actual {
            if let Some(d) = difference(name, case.section(name).unwrap_or(""), &text) {
                differences.push(d);
                case.sections.retain(|(n, _)| n != name);
                case.sections.push((name.to_string(), text));
            }
        }

        if differences.len() == 0 {
            Ok(())
        }
        else if run().update {
            case.write()
        }
        else {
            Err(differences.join("\n    "))
        }
    }

    // Tests of many variations of a transaction ----------------------------------------------------------------------

    // These do not check everything that is printed, but only what must be true of every variation

    const VARIED_CASES : [&str; 3] = ["legacy-transfer", "version-0-several-tables", "signers-all-keys"];

    // Reads a case which signs the transaction TRANSFER completely.  Returns its arguments, its values, and the
    // transaction.
    fn varied_case(name : &str) -> Result<(Vec<String>, Values, Vec<u8>), String>
    {
        let case = Case::read(&cases_directory().join(format!("{}.test", name)))?;
        let values = Values::new(&case)?;
        let transaction = values.find_bytes("TRANSFER").ok_or("the case has no TRANSFER")?.bytes.clone();
        Ok((case.arguments().iter().map(|a| a.to_string()).collect(), values, transaction))
    }

    fn run_variation(
        values : &Values,
        args : &[String],
        input : &str
    ) -> Result<(Outcome, Vec<(Vec<u8>, bool)>), String>
    {
        let args : Vec<&str> = args.iter().map(|a| a.as_str()).collect();
        let outcome = run_without_terminal(&values.directory, &args, None, input.as_bytes().to_vec())?;
        let stdout = String::from_utf8_lossy(&outcome.stdout).into_owned();
        check_signatures(&stdout)?;
        let transactions = find_transactions(&stdout)?;
        // solsign either signs, or says why not.  Any other status means that it crashed.
        let expected = if transactions.len() > 0 { "0" } else { "255" };
        if outcome.status != expected {
            return Err(format!("status is {}, not {}", outcome.status, expected));
        }
        if (transactions.len() == 0) && !String::from_utf8_lossy(&outcome.stderr).contains("Nothing was signed") {
            return Err("no reason was given for not signing".to_string());
        }
        Ok((outcome, transactions))
    }

    // A transaction that has been cut short, by any amount, is never signed
    fn vary_truncated() -> Result<(), String>
    {
        for name in VARIED_CASES {
            let (args, values, transaction) = varied_case(name)?;
            for length in 0..transaction.len() {
                let input = format!("{}\n", base64::encode(&transaction[..length]));
                let (_, signed) = run_variation(&values, &args, &input)
                    .map_err(|e| format!("{} cut to {} bytes: {}", name, length, e))?;
                if signed.len() > 0 {
                    return Err(format!("{} was signed although cut to {} bytes", name, length));
                }
            }
        }
        Ok(())
    }

    // Changing any byte of a transaction never crashes solsign, and if the result is signed, then what is signed is
    // exactly what was input
    fn vary_changed() -> Result<(), String>
    {
        for name in VARIED_CASES {
            let (args, values, transaction) = varied_case(name)?;
            for position in 0..transaction.len() {
                for change in [0x01, 0x80, 0xff] {
                    let mut changed = transaction.clone();
                    changed[position] ^= change;
                    let what = format!("{} with byte {} changed by {:02x}", name, position, change);
                    let (_, signed) = run_variation(&values, &args, &format!("{}\n", base64::encode(&changed)))
                        .map_err(|e| format!("{}: {}", what, e))?;
                    for (signed, _) in signed {
                        if split_transaction(&signed).1 != split_transaction(&changed).1 {
                            return Err(format!("{}: the message signed is not the one input", what));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    // A transaction can be split into two lines anywhere, with the same result
    fn vary_split() -> Result<(), String>
    {
        for name in VARIED_CASES {
            let (args, values, transaction) = varied_case(name)?;
            let encoded = base64::encode(&transaction);
            let (whole, _) = run_variation(&values, &args, &format!("{}\n", encoded))?;
            for position in 1..encoded.len() {
                let (first, second) = encoded.split_at(position);
                let (split, _) = run_variation(&values, &args, &format!("{}\n{}\n", first, second))
                    .map_err(|e| format!("{} split at {}: {}", name, position, e))?;
                if (split.stdout != whole.stdout) || (split.stderr != whole.stderr) {
                    return Err(format!("{} split at {} gives a different result", name, position));
                }
            }
        }
        Ok(())
    }

    // Running the tests ----------------------------------------------------------------------------------------------

    fn cases_directory() -> PathBuf
    {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/cases")
    }

    pub fn main()
    {
        let (mut seed, mut update, mut show) = (None, false, false);
        let mut filters = vec![];
        let mut args = std::env::args().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--update" => update = true,
                "--show" => show = true,
                "--seed" if args.len() > 0 => seed = args.next(),
                option if option.starts_with("-") => {
                    eprintln!("Usage: cargo test -- [--update] [--show] [--seed SEED] [PART_OF_TEST_NAME]...");
                    std::process::exit(1);
                },
                _ => filters.push(arg)
            }
        }

        let seed = seed.unwrap_or_else(|| {
            let mut bytes = [0_u8; 8];
            std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut bytes)).expect("no random numbers");
            bytes.iter().map(|b| format!("{:02x}", b)).collect()
        });
        let directory = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("solsign-{}", std::process::id()));
        let _ = RUN.set(Run { seed, directory, update, show });

        type Test = (String, Box<dyn Fn() -> Result<(), String> + Send + Sync>);

        let mut tests : Vec<Test> = vec![
            ("vary-truncated".to_string(), Box::new(vary_truncated)),
            ("vary-changed".to_string(), Box::new(vary_changed)),
            ("vary-split".to_string(), Box::new(vary_split)),
        ];
        for entry in std::fs::read_dir(cases_directory()).expect("cannot read cases") {
            let path = entry.expect("cannot read cases").path();
            if path.extension().map_or(false, |e| e == "test") {
                let name = path.file_stem().unwrap().to_string_lossy().into_owned();
                tests.push((name, Box::new(move || run_case(&path))));
            }
        }
        tests.retain(|(name, _)| (filters.len() == 0) || filters.iter().any(|f| name.contains(f.as_str())));
        tests.sort_by(|a, b| a.0.cmp(&b.0));

        // Run the tests, as many at once as there are processors, or one at a time if they are to print anything
        let threads = if run().show { 1 } else { std::thread::available_parallelism().map_or(4, |n| n.get()) };
        let next = AtomicUsize::new(0);
        let results = Mutex::new(Vec::<(usize, Result<(), String>)>::new());
        std::thread::scope(|scope| {
            for _ in 0..threads {
                scope.spawn(|| loop {
                    let Some((_, test)) = tests.get(next.fetch_add(1, Ordering::Relaxed)) else { return };
                    let index = tests.iter().position(|(_, t)| std::ptr::eq(t, test)).unwrap();
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| test()))
                        .unwrap_or(Err("the test itself failed; see above".to_string()));
                    results.lock().unwrap().push((index, result));
                });
            }
        });

        let _ = std::fs::remove_dir_all(&run().directory);

        let mut results = results.into_inner().unwrap();
        results.sort_by_key(|(index, _)| *index);
        let mut failures = 0;
        for (index, result) in &results {
            match result {
                Ok(()) => println!("ok      {}", tests[*index].0),
                Err(e) => {
                    println!("FAILED  {}\n    {}", tests[*index].0, e);
                    failures += 1;
                }
            }
        }
        println!("\n{} tests passed, {} failed", results.len() - failures, failures);
        println!("To use the same keys again: cargo test --release -- --seed {}\n", run().seed);
        if (failures > 0) || (results.len() == 0) {
            std::process::exit(1);
        }
    }
}
