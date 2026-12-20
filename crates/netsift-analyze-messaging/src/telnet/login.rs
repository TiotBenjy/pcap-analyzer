//! Login detection of a Telnet session: user name and password typed at the server's prompts,
//! emitted as [`Credential`]s once the following output tells whether they were accepted.
//!
//! The prompt is the server's current (unfinished) line when the client starts typing a line.
//! The tracker sees the tokens of the transcript after echo merging, so an absorbed echo never
//! reaches the server line. A line typed without any echo while the server echoes is held
//! ([`Login::defer_line`]) until the server answers: a password if the answer is not its echo
//! ([`Login::confirm_suspect`]), whatever the prompt.
//!
//! A password being typed stays one across a reassembly gap of the client, also when the gap took
//! its first keys (a password prompt left unanswered): the rest of the line is still secret, but
//! the value is incomplete and no credential is emitted for it.

use std::fmt;

use netsift_flow::{FlowId, FlowKey};

use super::transcript::Token;
use crate::analyzer::RecordSink;
use crate::record::{Credential, MessagingRecord, SecretState};
use netsift_analyze_core::credential::text::{MAX_IDENTITY, MAX_SECRET};
use netsift_analyze_core::credential::{MAX_PER_FLOW, base_credential};

/// Server line kept for prompt detection (its end only), in bytes.
const MAX_SERVER_LINE: usize = 256;

/// Outcome of a login attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginResult {
    Accepted,
    Rejected,
}

impl LoginResult {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
        }
    }
}

/// What the client is typing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    /// Not at a login prompt.
    Other,
    User,
    Password,
}

/// Kind of a server prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Prompt {
    User,
    Password,
    Shell,
    Other,
}

/// Endings of a user name prompt (lower case), before its colon.
const USER_PROMPTS: [&str; 11] = [
    "login",
    "username",
    "user name",
    "user",
    "login as",
    "utilisateur",
    "identifiant",
    "benutzername",
    "benutzer",
    "usuario",
    "nom d'utilisateur",
];
/// Words of a password prompt (lower case): English, French, German, Spanish, Portuguese, Dutch,
/// then (P7.1) Italian, Nordic, Polish, Czech, Turkish, Russian and passphrases.
const PASSWORD_WORDS: [&str; 20] = [
    "password",
    "passwd",
    "passcode",
    "mot de passe",
    "passwort",
    "kennwort",
    "contraseña",
    "senha",
    "wachtwoord",
    "passphrase",
    "pass phrase",
    "parola",
    "lösenord",
    "passord",
    "adgangskode",
    "salasana",
    "hasło",
    "heslo",
    "şifre",
    "пароль",
];
/// Short words of a secret prompt, recognized only as a whole word before the colon (`PIN:`,
/// `Enter OTP:`, `Verification code:`), never inside another word (`barcode:`, `spin:`). `code`
/// alone is not one (`Country code:`, `Zip code:`): only the phrases that name a secret code.
const SECRET_CODE_WORDS: [&str; 13] = [
    "pin",
    "otp",
    "token",
    "access code",
    "auth code",
    "authentication code",
    "authorization code",
    "one-time code",
    "security code",
    "verification code",
    "code secret",
    "code d'accès",
    "code de vérification",
];
/// Words of a server line that rejects a login (lower case).
const REJECTED: [&str; 6] = [
    "incorrect",
    "failed",
    "failure",
    "invalid",
    "denied",
    "bad password",
];

/// Classifies the server's current line, read as a prompt.
fn prompt(line: &[u8]) -> Prompt {
    let text = String::from_utf8_lossy(line).to_lowercase();
    let text = text.trim_end();
    // `Password:`, `Mot de passe :`, `Enter password`, `Passwort?`
    let bare = text.trim_end_matches([':', '?']).trim_end();
    let colon = bare.len() < text.len();
    if colon && USER_PROMPTS.iter().any(|p| bare.ends_with(p)) {
        return Prompt::User;
    }
    if PASSWORD_WORDS.iter().any(|w| bare.ends_with(w))
        || (colon && PASSWORD_WORDS.iter().any(|w| bare.contains(w)))
        || (colon && SECRET_CODE_WORDS.iter().any(|w| ends_with_word(bare, w)))
    {
        return Prompt::Password;
    }
    if text.ends_with(['$', '#', '>', '%']) {
        return Prompt::Shell;
    }
    Prompt::Other
}

/// `text` ends with the whole word `word` (no letter or digit just before it).
fn ends_with_word(text: &str, word: &str) -> bool {
    text.strip_suffix(word)
        .is_some_and(|head| !head.chars().next_back().is_some_and(char::is_alphanumeric))
}

/// Result announced by a complete server line, if any.
fn outcome(line: &[u8]) -> Option<LoginResult> {
    let text = String::from_utf8_lossy(line).to_ascii_lowercase();
    if REJECTED.iter().any(|w| text.contains(w)) {
        return Some(LoginResult::Rejected);
    }
    if text.contains("last login") || text.contains("welcome") {
        return Some(LoginResult::Accepted);
    }
    None
}

/// Login state of one session. `Debug` shows no input, name nor secret.
#[allow(clippy::struct_excessive_bools)] // Independent states of the line being typed.
pub(crate) struct Login {
    id: FlowId,
    /// Oriented key (client first).
    key: FlowKey,
    server_line: Vec<u8>,
    field: Field,
    /// The client started typing the current line.
    typing: bool,
    input: Vec<u8>,
    /// A gap removed part of the password being typed.
    damaged: bool,
    /// A password prompt ended (or was cut) without the client typing at it yet.
    password_open: bool,
    /// The line being typed ends as a suspect (no echo): kept until the server answers.
    defer: bool,
    /// The last line typed without echo, and the field it was typed at.
    suspect: Option<(Field, String)>,
    user: Option<String>,
    pending: Option<Credential>,
    emitted: usize,
    /// Passwords typed.
    pub(crate) attempts: u32,
    pub(crate) accepted_user: Option<String>,
    /// User name of the last attempt.
    pub(crate) last_user: Option<String>,
    /// Accepted once one attempt was, else rejected once one was.
    overall: Option<LoginResult>,
}

impl fmt::Debug for Login {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Login")
            .field("id", &self.id)
            .field("field", &self.field)
            .field("pending", &self.pending.is_some())
            .field("attempts", &self.attempts)
            .finish_non_exhaustive()
    }
}

impl Login {
    pub(crate) fn new(id: FlowId, key: FlowKey) -> Self {
        Self {
            id,
            key,
            server_line: Vec::new(),
            field: Field::Other,
            typing: false,
            input: Vec::new(),
            damaged: false,
            password_open: false,
            defer: false,
            suspect: None,
            user: None,
            pending: None,
            emitted: 0,
            attempts: 0,
            accepted_user: None,
            last_user: None,
            overall: None,
        }
    }

    /// Bytes are missing in one direction (`client`: the client's). On the client side, the
    /// line being typed is dropped, but a password being typed, or about to be typed at an
    /// unanswered password prompt, stays a password up to the end of its line (its value is
    /// incomplete: no credential). On the server side, only the prompt being read is dropped.
    pub(crate) fn reset(&mut self, client: bool) {
        if prompt(&self.server_line) == Prompt::Password {
            self.password_open = true;
        }
        self.server_line.clear();
        if !client {
            return;
        }
        self.input.clear();
        if self.field == Field::Password {
            self.damaged = true;
        } else if !self.typing && self.password_open {
            self.field = Field::Password;
            self.typing = true;
            self.damaged = true;
        } else {
            self.field = Field::Other;
            self.typing = false;
        }
    }

    /// The line being typed got no echo from a server that echoes: at its end it is held as a
    /// suspect instead of being read (user name, command), until the server answers.
    pub(crate) fn defer_line(&mut self) {
        if self.typing && self.field != Field::Password && self.suspect.is_none() {
            self.defer = true;
        }
    }

    /// Value of the suspect line, to compare with the server's answer.
    pub(crate) fn suspect_bytes(&self) -> Option<&[u8]> {
        self.suspect.as_ref().map(|(_, v)| v.as_bytes())
    }

    /// The server did not echo the suspect line: it was a password.
    pub(crate) fn confirm_suspect(
        &mut self,
        ts: i64,
        env_user: Option<&str>,
        out: &mut dyn RecordSink<MessagingRecord>,
    ) {
        if let Some((_, value)) = self.suspect.take() {
            self.password_entered(value, ts, env_user, true, out);
        }
    }

    /// The server echoed the suspect line: it is read as typed (user name, command).
    pub(crate) fn dismiss_suspect(&mut self) {
        if let Some((field, value)) = self.suspect.take() {
            self.typed_line(field, &value);
        }
    }

    /// No answer before the end of the flow: the line stays masked, without credential.
    pub(crate) fn drop_suspect(&mut self) {
        self.suspect = None;
    }

    /// The client typed `token`; returns `true` when it belongs to a password (secret).
    pub(crate) fn client(
        &mut self,
        token: Token,
        ts: i64,
        env_user: Option<&str>,
        out: &mut dyn RecordSink<MessagingRecord>,
    ) -> bool {
        if !self.typing {
            self.typing = true;
            let p = prompt(&self.server_line);
            self.password_open = false;
            if self.pending.is_some() {
                match p {
                    Prompt::User | Prompt::Password => self.resolve(LoginResult::Rejected, out),
                    Prompt::Shell => self.resolve(LoginResult::Accepted, out),
                    Prompt::Other => {}
                }
            }
            self.field = match p {
                Prompt::User => Field::User,
                Prompt::Password => Field::Password,
                Prompt::Shell | Prompt::Other => Field::Other,
            };
        }
        let secret = self.field == Field::Password;
        match token {
            Token::Char(c) => {
                // Every line is kept (bounded): it may turn out to be a password.
                if self.input.len() < MAX_SECRET {
                    self.input.push(c);
                }
                secret
            }
            Token::Erase => {
                self.input.pop();
                false
            }
            Token::EraseLine | Token::EraseWord => {
                self.input.clear();
                false
            }
            Token::Newline => {
                self.end_of_input(ts, env_user, out);
                false
            }
        }
    }

    /// The server sent `token` (not an absorbed echo).
    pub(crate) fn server(&mut self, token: Token, out: &mut dyn RecordSink<MessagingRecord>) {
        match token {
            Token::Char(c) => {
                if self.server_line.len() >= MAX_SERVER_LINE {
                    self.server_line.drain(..MAX_SERVER_LINE / 2);
                }
                self.server_line.push(c);
            }
            Token::Erase => {
                self.server_line.pop();
            }
            Token::EraseLine | Token::EraseWord => {}
            Token::Newline => {
                if self.pending.is_some()
                    && let Some(result) = outcome(&self.server_line)
                {
                    self.resolve(result, out);
                }
                if prompt(&self.server_line) == Prompt::Password {
                    self.password_open = true;
                }
                self.server_line.clear();
            }
        }
    }

    fn end_of_input(
        &mut self,
        ts: i64,
        env_user: Option<&str>,
        out: &mut dyn RecordSink<MessagingRecord>,
    ) {
        let value = String::from_utf8_lossy(&self.input).into_owned();
        if self.defer && !value.is_empty() {
            self.suspect = Some((self.field, value));
        } else if self.field == Field::Password {
            if !value.is_empty() && !self.damaged {
                self.password_entered(value, ts, env_user, false, out);
            }
        } else {
            self.typed_line(self.field, &value);
        }
        self.input.clear();
        self.typing = false;
        self.field = Field::Other;
        self.damaged = false;
        self.defer = false;
        self.password_open = false;
        // The server's next output starts a new prompt.
        self.server_line.clear();
    }

    /// A line typed at a user name prompt, or elsewhere (not a password).
    fn typed_line(&mut self, field: Field, value: &str) {
        if field == Field::User {
            let name: String = value.trim().chars().take(MAX_IDENTITY).collect();
            self.user = (!name.is_empty()).then_some(name);
        }
    }

    /// A complete password: a credential waiting for the server's verdict.
    fn password_entered(
        &mut self,
        value: String,
        ts: i64,
        env_user: Option<&str>,
        by_echo: bool,
        out: &mut dyn RecordSink<MessagingRecord>,
    ) {
        self.attempts = self.attempts.saturating_add(1);
        let mut cred = base_credential(
            "telnet",
            "telnet",
            self.id,
            &self.key,
            ts,
            SecretState::Plaintext,
        );
        cred.username = self.user.take().or_else(|| env_user.map(str::to_owned));
        cred.secret = Some(value);
        if by_echo {
            cred.details
                .push(("detected".to_owned(), "no-echo".to_owned()));
        }
        if cred.username.is_some() {
            self.last_user.clone_from(&cred.username);
        }
        if let Some(old) = self.pending.replace(cred) {
            self.emit(old, out);
        }
    }

    fn resolve(&mut self, result: LoginResult, out: &mut dyn RecordSink<MessagingRecord>) {
        let Some(mut cred) = self.pending.take() else {
            return;
        };
        match result {
            LoginResult::Accepted => {
                self.overall = Some(LoginResult::Accepted);
                if self.accepted_user.is_none() {
                    self.accepted_user.clone_from(&cred.username);
                }
            }
            LoginResult::Rejected => {
                self.overall.get_or_insert(LoginResult::Rejected);
            }
        }
        cred.details
            .push(("result".to_owned(), result.as_str().to_owned()));
        self.emit(cred, out);
    }

    fn emit(&mut self, cred: Credential, out: &mut dyn RecordSink<MessagingRecord>) {
        if self.emitted < MAX_PER_FLOW {
            self.emitted += 1;
            out.emit(MessagingRecord::Credential(cred));
        }
    }

    /// End of the flow: an attempt without result goes as is.
    pub(crate) fn end(&mut self, out: &mut dyn RecordSink<MessagingRecord>) {
        if let Some(cred) = self.pending.take() {
            self.emit(cred, out);
        }
    }

    /// Overall result: accepted if one attempt was, else rejected if one was.
    pub(crate) fn result(&self) -> Option<LoginResult> {
        self.overall
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompts() {
        assert_eq!(prompt(b"login: "), Prompt::User);
        assert_eq!(prompt(b"OpenBSD (oof)\nUsername:"), Prompt::User);
        assert_eq!(prompt(b"Password:"), Prompt::Password);
        assert_eq!(prompt(b"jdoe@host's password: "), Prompt::Password);
        assert_eq!(prompt(b"Enter PASSCODE:"), Prompt::Password);
        assert_eq!(prompt("Mot de passe : ".as_bytes()), Prompt::Password);
        assert_eq!(prompt(b"Passwort:"), Prompt::Password);
        assert_eq!(prompt(b"Enter password"), Prompt::Password);
        assert_eq!(prompt("Contraseña:".as_bytes()), Prompt::Password);
        assert_eq!(prompt(b"Nom d'utilisateur : "), Prompt::User);
        assert_eq!(prompt(b"Benutzername:"), Prompt::User);
        // Other languages and short secret words (P7.1).
        assert_eq!(prompt("Hasło:".as_bytes()), Prompt::Password);
        assert_eq!(prompt("Пароль: ".as_bytes()), Prompt::Password);
        assert_eq!(prompt(b"Enter passphrase for key:"), Prompt::Password);
        assert_eq!(prompt(b"PIN:"), Prompt::Password);
        assert_eq!(prompt(b"Verification code : "), Prompt::Password);
        assert_eq!(prompt(b"Enter one-time code:"), Prompt::Password);
        assert_eq!(prompt("Code d'accès :".as_bytes()), Prompt::Password);
        assert_eq!(prompt(b"Enter OTP:"), Prompt::Password);
        assert_eq!(prompt(b"Access token:"), Prompt::Password);
        // Only a whole word before a colon.
        assert_eq!(prompt(b"spin:"), Prompt::Other);
        assert_eq!(prompt(b"barcode:"), Prompt::Other);
        assert_eq!(prompt(b"PIN code reset"), Prompt::Other);
        // `code` alone names no secret.
        assert_eq!(prompt(b"Code : "), Prompt::Other);
        assert_eq!(prompt(b"Enter country code:"), Prompt::Other);
        assert_eq!(prompt(b"Zip code:"), Prompt::Other);
        // A user word without colon is no prompt (`last login`...).
        assert_eq!(prompt(b"Welcome user"), Prompt::Other);
        assert_eq!(prompt(b"password policy changed today"), Prompt::Other);
        assert_eq!(prompt(b"[jdoe@host ~]$ "), Prompt::Shell);
        assert_eq!(prompt(b"Router#"), Prompt::Shell);
        assert_eq!(prompt(b"Press any key"), Prompt::Other);
        assert_eq!(prompt(b""), Prompt::Other);
    }

    #[test]
    fn outcomes() {
        assert_eq!(outcome(b"Login incorrect"), Some(LoginResult::Rejected));
        assert_eq!(
            outcome(b"% Authentication failed"),
            Some(LoginResult::Rejected)
        );
        assert_eq!(
            outcome(b"Last login: Sat Nov 27 20:11:43"),
            Some(LoginResult::Accepted)
        );
        assert_eq!(outcome(b"Welcome to OpenBSD"), Some(LoginResult::Accepted));
        assert_eq!(outcome(b"OpenBSD 2.6"), None);
    }
}
