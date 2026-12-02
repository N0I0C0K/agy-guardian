//! Zero-dependency POSIX shell analyzers modeled after Codex `bash.rs` and
//! `is_dangerous_command.rs`:
//! 1. [`parse_plain_command_sequence`] strictly parses literal word-only commands
//!    joined by safe operators (`&&`, `||`, `;`, `|`), failing closed on any
//!    dynamic or complex syntax.
//! 2. [`detect_dangerous_command`] and [`detect_wrapped_sudo`] extract command
//!    segments across complex syntax and unwrap wrappers (`sudo`, `env`,
//!    `sh/bash/zsh/dash -c|-lc`) to block catastrophic commands regardless of
//!    packaging or path qualification.

const MAX_PLAIN_UNWRAP_DEPTH: usize = 4;
const MAX_DANGEROUS_WRAPPER_DEPTH: usize = 8;

/// Parses a shell command string consisting strictly of literal word-only
/// commands joined by safe operators (`&&`, `||`, `;`, `|`).
///
/// Unwraps plain `[sh|bash|zsh|dash, "-c"|"-lc", script]` invocations up to
/// depth 4 so `bash -lc "cd /repo && git status"` expands into its constituent
/// plain commands.
///
/// Returns `None` on any dynamic/unsafe syntax: unclosed quotes, trailing `\`,
/// newlines, redirections (`>`, `<`), backgrounding (`&`), command substitution
/// (`` ` ``, `$(`), variable expansion (`$`), subshells/braces (`()`, `{}`),
/// comments, leading `KEY=VAL` assignments, or shell control-flow keywords.
pub fn parse_plain_command_sequence(cmd: &str) -> Option<Vec<Vec<String>>> {
    parse_plain_with_depth(cmd, 0)
}

fn parse_plain_with_depth(cmd: &str, depth: usize) -> Option<Vec<Vec<String>>> {
    if depth > MAX_PLAIN_UNWRAP_DEPTH {
        return None;
    }

    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return None;
    }

    let bytes = trimmed.as_bytes();
    let mut i = 0;
    let mut commands: Vec<Vec<String>> = Vec::new();
    let mut current: Vec<String> = Vec::new();
    let mut expect_command = true;

    while i < bytes.len() {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }

        let b = bytes[i];
        if matches!(
            b,
            b'\n' | b'\r' | b'>' | b'<' | b'(' | b')' | b'{' | b'}' | b'`' | b'$'
        ) {
            return None;
        }

        if b == b';' {
            if expect_command || current.is_empty() {
                return None;
            }
            commands.push(std::mem::take(&mut current));
            expect_command = true;
            i += 1;
            continue;
        }

        if b == b'|' {
            if expect_command || current.is_empty() {
                return None;
            }
            commands.push(std::mem::take(&mut current));
            expect_command = true;
            i += if i + 1 < bytes.len() && bytes[i + 1] == b'|' {
                2
            } else {
                1
            };
            continue;
        }

        if b == b'&' {
            if i + 1 >= bytes.len() || bytes[i + 1] != b'&' {
                return None;
            }
            if expect_command || current.is_empty() {
                return None;
            }
            commands.push(std::mem::take(&mut current));
            expect_command = true;
            i += 2;
            continue;
        }

        if b == b'#' {
            return None;
        }

        let (word, next_idx) = parse_plain_word(trimmed, i)?;
        i = next_idx;
        expect_command = false;
        current.push(word);
    }

    if expect_command || current.is_empty() {
        return None;
    }
    commands.push(current);

    let mut out = Vec::new();
    for argv in commands {
        if is_control_or_eval_keyword(&argv[0]) || is_env_assignment(&argv[0]) {
            return None;
        }
        if let Some(script) = extract_shell_c_script(&argv) {
            let nested = parse_plain_with_depth(script, depth + 1)?;
            out.extend(nested);
        } else {
            out.push(argv);
        }
    }

    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn parse_plain_word(src: &str, start: usize) -> Option<(String, usize)> {
    let bytes = src.as_bytes();
    let mut i = start;
    let mut word = String::new();
    let mut has_token = false;

    while i < bytes.len() {
        let b = bytes[i];
        if matches!(
            b,
            b' ' | b'\t'
                | b';'
                | b'|'
                | b'&'
                | b'\n'
                | b'\r'
                | b'>'
                | b'<'
                | b'('
                | b')'
                | b'{'
                | b'}'
        ) {
            break;
        }

        match b {
            b'\'' => {
                has_token = true;
                i += 1;
                let quote_start = i;
                while i < bytes.len() && bytes[i] != b'\'' {
                    i += 1;
                }
                if i >= bytes.len() {
                    return None;
                }
                word.push_str(&src[quote_start..i]);
                i += 1;
            }
            b'"' => {
                has_token = true;
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    let db = bytes[i];
                    if matches!(db, b'`' | b'$') {
                        return None;
                    }
                    if db == b'\\' {
                        if i + 1 >= bytes.len() {
                            return None;
                        }
                        let next = bytes[i + 1];
                        if matches!(next, b'"' | b'\\' | b'$' | b'`') {
                            word.push(next as char);
                            i += 2;
                        } else {
                            word.push('\\');
                            let ch = src[i + 1..].chars().next()?;
                            word.push(ch);
                            i += 1 + ch.len_utf8();
                        }
                    } else {
                        let ch = src[i..].chars().next()?;
                        word.push(ch);
                        i += ch.len_utf8();
                    }
                }
                if i >= bytes.len() {
                    return None;
                }
                i += 1;
            }
            b'\\' => {
                has_token = true;
                if i + 1 >= bytes.len() {
                    return None;
                }
                let ch = src[i + 1..].chars().next()?;
                if matches!(ch, '\n' | '\r') {
                    return None;
                }
                word.push(ch);
                i += 1 + ch.len_utf8();
            }
            b'`' | b'$' => return None,
            _ => {
                has_token = true;
                let ch = src[i..].chars().next()?;
                word.push(ch);
                i += ch.len_utf8();
            }
        }
    }

    has_token.then_some((word, i))
}

fn is_control_or_eval_keyword(word: &str) -> bool {
    matches!(
        word,
        "if" | "then"
            | "else"
            | "elif"
            | "fi"
            | "for"
            | "while"
            | "until"
            | "do"
            | "done"
            | "case"
            | "esac"
            | "function"
            | "eval"
            | "exec"
            | "source"
            | "."
            | "select"
            | "time"
            | "coproc"
    )
}

fn is_env_assignment(word: &str) -> bool {
    let Some((name, _)) = word.split_once('=') else {
        return false;
    };
    !name.is_empty()
        && !name.starts_with('-')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn extract_shell_c_script(argv: &[String]) -> Option<&str> {
    let [shell, flag, script] = argv else {
        return None;
    };
    let name = executable_basename(shell)?;
    if matches!(name, "sh" | "bash" | "zsh" | "dash")
        && matches!(flag.as_str(), "-c" | "-lc" | "-cl")
    {
        Some(script.as_str())
    } else {
        None
    }
}

/// Scans a shell command string (including complex syntax, `$()` / `` ` `` substitutions,
/// control flow, `env`/`sudo`/`sh -c` wrappers, and path-qualified executables like
/// `/bin/rm`) for catastrophic destructive operations.
pub fn detect_dangerous_command(cmd: &str) -> Option<String> {
    scan_dangerous_script(cmd, 0)
}

/// Returns true when `sudo` appears anywhere in the command, including inside
/// `env ... sudo` or `bash -c 'sudo ...'` wrappers.
pub fn detect_wrapped_sudo(cmd: &str) -> bool {
    scan_sudo_script(cmd, 0)
}

fn scan_dangerous_script(script: &str, depth: usize) -> Option<String> {
    if depth > MAX_DANGEROUS_WRAPPER_DEPTH {
        return Some("command wrapper nesting exceeded safety limit".to_string());
    }

    for words in extract_permissive_segments(script) {
        if let Some(reason) = scan_dangerous_words(&words, depth) {
            return Some(reason);
        }
    }
    None
}

fn scan_dangerous_words(words: &[String], depth: usize) -> Option<String> {
    if depth > MAX_DANGEROUS_WRAPPER_DEPTH {
        return Some("command wrapper nesting exceeded safety limit".to_string());
    }

    let trimmed = strip_leading_keywords_and_envs(words);
    let (head, tail) = trimmed.split_first()?;
    let base = executable_basename(head)?;
    let base_lower = base.to_ascii_lowercase();

    match base_lower.as_str() {
        "sudo" => scan_dangerous_words(tail, depth + 1),
        "env" => {
            let after_env = skip_env_prefix(tail);
            scan_dangerous_words(after_env, depth + 1)
        }
        "sh" | "bash" | "zsh" | "dash" => {
            if let Some(inner) = extract_shell_c_script_lenient(tail) {
                scan_dangerous_script(inner, depth + 1)
            } else {
                None
            }
        }
        "rm" => {
            if rm_targets_catastrophic_root(tail) {
                Some("destructive forced `rm` targeting catastrophic path".to_string())
            } else {
                None
            }
        }
        "wipefs" | "fdisk" | "parted" => Some(format!("destructive disk utility `{base_lower}`")),
        b if b == "mkfs" || b.starts_with("mkfs.") => Some(format!(
            "destructive filesystem format utility `{base_lower}`"
        )),
        "dd" => {
            if tail
                .iter()
                .any(|arg| arg.to_ascii_lowercase().starts_with("of=/dev/"))
            {
                Some("destructive `dd` targeting block device".to_string())
            } else {
                None
            }
        }
        "git" => {
            if is_forced_git_push(tail) {
                Some("destructive `git push --force` / `-f`".to_string())
            } else {
                None
            }
        }
        _ => None,
    }
}

fn scan_sudo_script(script: &str, depth: usize) -> bool {
    if depth > MAX_DANGEROUS_WRAPPER_DEPTH {
        return true;
    }

    for words in extract_permissive_segments(script) {
        if scan_sudo_words(&words, depth) {
            return true;
        }
    }
    false
}

fn scan_sudo_words(words: &[String], depth: usize) -> bool {
    if depth > MAX_DANGEROUS_WRAPPER_DEPTH {
        return true;
    }

    let trimmed = strip_leading_keywords_and_envs(words);
    let Some((head, tail)) = trimmed.split_first() else {
        return false;
    };
    let Some(base) = executable_basename(head) else {
        return false;
    };
    match base.to_ascii_lowercase().as_str() {
        "sudo" => true,
        "env" => scan_sudo_words(skip_env_prefix(tail), depth + 1),
        "sh" | "bash" | "zsh" | "dash" => extract_shell_c_script_lenient(tail)
            .is_some_and(|inner| scan_sudo_script(inner, depth + 1)),
        _ => false,
    }
}

fn executable_basename(raw: &str) -> Option<&str> {
    raw.rsplit(['/', '\\']).next().filter(|s| !s.is_empty())
}

fn strip_leading_keywords_and_envs(mut words: &[String]) -> &[String] {
    while let Some(first) = words.first() {
        if matches!(
            first.as_str(),
            "if" | "then" | "else" | "elif" | "fi" | "do" | "done" | "time" | "command"
        ) || is_env_assignment(first)
        {
            words = &words[1..];
        } else {
            break;
        }
    }
    words
}

fn skip_env_prefix(args: &[String]) -> &[String] {
    let mut idx = 0;
    while let Some(arg) = args.get(idx) {
        if arg == "--" {
            idx += 1;
            break;
        }
        if matches!(
            arg.as_str(),
            "-i" | "--ignore-environment" | "-0" | "--null"
        ) || is_env_assignment(arg)
        {
            idx += 1;
            continue;
        }
        if matches!(arg.as_str(), "-u" | "--unset" | "-C" | "--chdir") {
            idx = (idx + 2).min(args.len());
            continue;
        }
        if arg.starts_with('-') {
            idx += 1;
            continue;
        }
        break;
    }
    &args[idx..]
}

fn extract_shell_c_script_lenient(args: &[String]) -> Option<&str> {
    let mut idx = 0;
    while let Some(arg) = args.get(idx) {
        if matches!(arg.as_str(), "-c" | "-lc" | "-cl") {
            return args.get(idx + 1).map(String::as_str);
        }
        if arg == "--" {
            break;
        }
        if arg.starts_with('-') {
            idx += 1;
            continue;
        }
        break;
    }
    None
}

fn rm_targets_catastrophic_root(args: &[String]) -> bool {
    let mut has_force = false;
    let mut after_double_dash = false;
    let mut targets: Vec<&str> = Vec::new();

    for arg in args {
        if after_double_dash {
            targets.push(arg.as_str());
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
            continue;
        }
        if arg == "--force" {
            has_force = true;
            continue;
        }
        if arg.starts_with("--") {
            continue;
        }
        if arg.starts_with('-') && arg.len() > 1 {
            if arg[1..].contains('f') {
                has_force = true;
            }
            continue;
        }
        targets.push(arg.as_str());
    }

    if !has_force {
        return false;
    }

    targets.into_iter().any(is_catastrophic_rm_target)
}

fn is_catastrophic_rm_target(raw: &str) -> bool {
    let t = raw.trim();
    matches!(
        t,
        "/" | "/*" | "~" | "~/" | "$HOME" | "$HOME/" | "${HOME}" | "${HOME}/" | ".." | "../"
    )
}

fn is_forced_git_push(args: &[String]) -> bool {
    let mut idx = 0;
    while let Some(arg) = args.get(idx) {
        if matches!(arg.as_str(), "-C" | "-c" | "--git-dir" | "--work-tree") {
            idx += 2;
            continue;
        }
        if arg.starts_with('-') {
            idx += 1;
            continue;
        }
        if arg == "push" {
            return args[idx + 1..]
                .iter()
                .take_while(|a| a.as_str() != "--")
                .any(|a| a == "-f" || a == "--force");
        }
        return false;
    }
    false
}

/// Permissively extracts candidate command word slices across operators (`&&`,
/// `||`, `;`, `|`, `&`, newlines, parentheses, braces, backticks, `$(...)`) for
/// dangerous-command detection. Never use this for allowlisting.
fn extract_permissive_segments(script: &str) -> Vec<Vec<String>> {
    let mut segments: Vec<Vec<String>> = Vec::new();
    let mut current: Vec<String> = Vec::new();
    let bytes = script.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if matches!(b, b' ' | b'\t') {
            i += 1;
            continue;
        }

        if matches!(
            b,
            b';' | b'|' | b'&' | b'\n' | b'\r' | b'(' | b')' | b'{' | b'}' | b'`'
        ) {
            if !current.is_empty() {
                segments.push(std::mem::take(&mut current));
            }
            i += 1;
            continue;
        }

        if b == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'(' {
            if !current.is_empty() {
                segments.push(std::mem::take(&mut current));
            }
            i += 2;
            continue;
        }

        if matches!(b, b'>' | b'<') {
            i += 1;
            continue;
        }

        let (word, next_idx, nested) = parse_permissive_word(script, i);
        if !word.is_empty() {
            current.push(word);
        }
        for sub in nested {
            segments.extend(extract_permissive_segments(&sub));
        }
        i = next_idx.max(i + 1);
    }

    if !current.is_empty() {
        segments.push(current);
    }

    segments
}

fn parse_permissive_word(src: &str, start: usize) -> (String, usize, Vec<String>) {
    let bytes = src.as_bytes();
    let mut i = start;
    let mut word = String::new();
    let mut nested = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        if matches!(
            b,
            b' ' | b'\t'
                | b';'
                | b'|'
                | b'&'
                | b'\n'
                | b'\r'
                | b'('
                | b')'
                | b'{'
                | b'}'
                | b'>'
                | b'<'
                | b'`'
        ) {
            break;
        }
        if b == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'(' {
            break;
        }

        match b {
            b'\'' => {
                i += 1;
                let qs = i;
                while i < bytes.len() && bytes[i] != b'\'' {
                    i += 1;
                }
                word.push_str(&src[qs..i]);
                if i < bytes.len() {
                    i += 1;
                }
            }
            b'"' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'(' {
                        i += 2;
                        let sub_start = i;
                        let mut depth = 1usize;
                        while i < bytes.len() && depth > 0 {
                            if bytes[i] == b'(' {
                                depth += 1;
                            } else if bytes[i] == b')' {
                                depth -= 1;
                            }
                            if depth > 0 {
                                i += 1;
                            }
                        }
                        nested.push(src[sub_start..i].to_string());
                        if i < bytes.len() {
                            i += 1;
                        }
                    } else if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        word.push(bytes[i + 1] as char);
                        i += 2;
                    } else {
                        let ch = src[i..].chars().next().unwrap_or_default();
                        word.push(ch);
                        i += ch.len_utf8().max(1);
                    }
                }
                if i < bytes.len() {
                    i += 1;
                }
            }
            b'\\' if i + 1 < bytes.len() => {
                let ch = src[i + 1..].chars().next().unwrap_or_default();
                word.push(ch);
                i += 1 + ch.len_utf8().max(1);
            }
            _ => {
                let ch = src[i..].chars().next().unwrap_or_default();
                word.push(ch);
                i += ch.len_utf8().max(1);
            }
        }
    }

    (word, i, nested)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plain_compound_commands_and_shell_wrappers() {
        assert_eq!(
            parse_plain_command_sequence("cd /repo && git status && git diff --stat | head -n 40"),
            Some(vec![
                vec!["cd".into(), "/repo".into()],
                vec!["git".into(), "status".into()],
                vec!["git".into(), "diff".into(), "--stat".into()],
                vec!["head".into(), "-n".into(), "40".into()],
            ])
        );

        assert_eq!(
            parse_plain_command_sequence(r#"bash -lc "cd /repo && rg 'foo bar' src""#),
            Some(vec![
                vec!["cd".into(), "/repo".into()],
                vec!["rg".into(), "foo bar".into(), "src".into()],
            ])
        );
    }

    #[test]
    fn rejects_unsafe_or_dynamic_shell_syntax() {
        for cmd in [
            "",
            "ls > out.txt",
            "cat < input.txt",
            "ls &",
            "echo $(id)",
            "echo \"$(id)\"",
            "echo `whoami`",
            "echo $HOME",
            "echo \"$HOME\"",
            "if true; then ls; fi",
            "eval 'ls'",
            "FOO=bar ls",
            "&& ls",
            "ls |",
            "ls\nrm -rf /",
            "(ls)",
            "{ ls; }",
            "cat 'unclosed",
        ] {
            assert_eq!(
                parse_plain_command_sequence(cmd),
                None,
                "expected `{cmd}` to fail closed"
            );
        }
    }

    #[test]
    fn detects_dangerous_commands_through_wrappers_and_paths() {
        for bad in [
            "rm -rf ~",
            "/bin/rm -r -f ~",
            "env FOO=1 /bin/rm -r -f ~",
            "bash -c 'rm -rf /'",
            "sudo rm --force /*",
            "echo \"$(rm -rf ~)\"",
            "if test -d /tmp; then rm -rf ../; fi",
            "sh -lc 'PATH=/tmp /sbin/mkfs.ext4 /dev/sda1'",
            "dd if=/dev/zero of=/dev/nvme0n1",
            "git -C /repo push --force origin main",
            "git push origin feat -f",
        ] {
            assert!(
                detect_dangerous_command(bad).is_some(),
                "expected `{bad}` to trigger dangerous command detection"
            );
        }

        for not_hard_deny in [
            "rm -rf ./target",
            "rm -rf /tmp/test-dir",
            "rm -- -f",
            "git push --force-with-lease origin feat",
            "echo 'rm -rf /'",
        ] {
            assert_eq!(
                detect_dangerous_command(not_hard_deny),
                None,
                "expected `{not_hard_deny}` NOT to match hard deny"
            );
        }
    }

    #[test]
    fn detects_wrapped_sudo() {
        assert!(detect_wrapped_sudo("sudo apt update"));
        assert!(detect_wrapped_sudo("bash -c 'sudo systemctl restart foo'"));
        assert!(detect_wrapped_sudo("env FOO=1 /usr/bin/sudo ls"));
        assert!(detect_wrapped_sudo("git status && sudo ls"));
        assert!(!detect_wrapped_sudo("echo 'sudo is a command'"));
    }
}
