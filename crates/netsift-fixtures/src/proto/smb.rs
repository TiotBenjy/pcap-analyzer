//! SMB2/3 messages and NTLMSSP tokens (MS-SMB2, MS-NLMP) for the SMB analyzer tests.
//!
//! These build byte-exact wire messages: an SMB2 header, a `NEGOTIATE` response, `SESSION_SETUP`
//! request/response carrying a security blob, and the three NTLMSSP messages. Strings in
//! NTLMSSP are UTF-16LE with the unicode negotiate flag set.

const NTLMSSP_SIGNATURE: &[u8; 8] = b"NTLMSSP\0";
const NEGOTIATE_UNICODE: u32 = 0x0000_0001;

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// Appends a security buffer field (`len`, `maxlen`, `offset`) pointing at `payload`, growing it.
fn push_field(fields: &mut Vec<u8>, payload: &mut Vec<u8>, base: usize, data: &[u8]) {
    let len = u16::try_from(data.len()).expect("field fits in u16");
    let offset = u32::try_from(base + payload.len()).expect("offset fits in u32");
    fields.extend_from_slice(&len.to_le_bytes());
    fields.extend_from_slice(&len.to_le_bytes());
    fields.extend_from_slice(&offset.to_le_bytes());
    payload.extend_from_slice(data);
}

/// NTLMSSP `NEGOTIATE` (type 1). The analyzer only checks the signature and type.
pub fn ntlmssp_negotiate() -> Vec<u8> {
    let mut out = NTLMSSP_SIGNATURE.to_vec();
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&NEGOTIATE_UNICODE.to_le_bytes());
    out.extend_from_slice(&[0u8; 8]); // domain fields
    out.extend_from_slice(&[0u8; 8]); // workstation fields
    out
}

/// NTLMSSP CHALLENGE (type 2) with the given 8-byte server challenge and target name.
pub fn ntlmssp_challenge(server_challenge: [u8; 8], target: &str) -> Vec<u8> {
    const HEADER: usize = 48;
    let mut header = Vec::with_capacity(HEADER);
    let mut payload = Vec::new();
    header.extend_from_slice(NTLMSSP_SIGNATURE);
    header.extend_from_slice(&2u32.to_le_bytes());
    // TargetName fields (8) at offset 12.
    let mut fields = Vec::new();
    push_field(&mut fields, &mut payload, HEADER, &utf16(target));
    header.extend_from_slice(&fields);
    header.extend_from_slice(&NEGOTIATE_UNICODE.to_le_bytes()); // flags at 20
    header.extend_from_slice(&server_challenge); // at 24
    header.extend_from_slice(&[0u8; 8]); // reserved at 32
    header.extend_from_slice(&[0u8; 8]); // TargetInfo fields at 40
    debug_assert_eq!(header.len(), HEADER);
    header.extend_from_slice(&payload);
    header
}

/// NTLMSSP AUTHENTICATE (type 3) with the given identity and response blobs.
pub fn ntlmssp_authenticate(
    domain: &str,
    user: &str,
    workstation: &str,
    lm_response: &[u8],
    nt_response: &[u8],
) -> Vec<u8> {
    const HEADER: usize = 64;
    let mut header = Vec::with_capacity(HEADER);
    let mut payload = Vec::new();
    let mut fields = Vec::new();
    header.extend_from_slice(NTLMSSP_SIGNATURE);
    header.extend_from_slice(&3u32.to_le_bytes());
    // Order in the header: LM(12), NT(20), Domain(28), User(36), Workstation(44), SessionKey(52).
    push_field(&mut fields, &mut payload, HEADER, lm_response);
    push_field(&mut fields, &mut payload, HEADER, nt_response);
    push_field(&mut fields, &mut payload, HEADER, &utf16(domain));
    push_field(&mut fields, &mut payload, HEADER, &utf16(user));
    push_field(&mut fields, &mut payload, HEADER, &utf16(workstation));
    push_field(&mut fields, &mut payload, HEADER, &[]); // encrypted session key
    header.extend_from_slice(&fields);
    header.extend_from_slice(&NEGOTIATE_UNICODE.to_le_bytes()); // flags at 60
    debug_assert_eq!(header.len(), HEADER);
    header.extend_from_slice(&payload);
    header
}

/// A 64-byte SMB2 header.
fn smb2_header(command: u16, flags: u32, status: u32) -> Vec<u8> {
    let mut h = Vec::with_capacity(64);
    h.extend_from_slice(b"\xfeSMB");
    h.extend_from_slice(&64u16.to_le_bytes()); // StructureSize
    h.extend_from_slice(&0u16.to_le_bytes()); // CreditCharge
    h.extend_from_slice(&status.to_le_bytes()); // Status
    h.extend_from_slice(&command.to_le_bytes());
    h.extend_from_slice(&1u16.to_le_bytes()); // CreditReqResp
    h.extend_from_slice(&flags.to_le_bytes());
    h.extend_from_slice(&0u32.to_le_bytes()); // NextCommand
    h.extend_from_slice(&0u64.to_le_bytes()); // MessageId
    h.extend_from_slice(&0u32.to_le_bytes()); // Reserved
    h.extend_from_slice(&0u32.to_le_bytes()); // TreeId
    h.extend_from_slice(&0u64.to_le_bytes()); // SessionId
    h.extend_from_slice(&[0u8; 16]); // Signature
    debug_assert_eq!(h.len(), 64);
    h
}

const FLAG_RESPONSE: u32 = 0x0000_0001;

/// SMB2 `NEGOTIATE` request (minimal; ignored by the analyzer but completes the exchange).
pub fn smb2_negotiate_request() -> Vec<u8> {
    let mut m = smb2_header(0x0000, 0, 0);
    m.extend_from_slice(&36u16.to_le_bytes()); // StructureSize
    m.extend_from_slice(&[0u8; 34]); // remaining fixed body
    m
}

/// SMB2 `NEGOTIATE` response advertising `dialect`, `security_mode` and `server_guid`.
pub fn smb2_negotiate_response(dialect: u16, security_mode: u16, server_guid: [u8; 16]) -> Vec<u8> {
    let mut m = smb2_header(0x0000, FLAG_RESPONSE, 0);
    m.extend_from_slice(&65u16.to_le_bytes()); // StructureSize
    m.extend_from_slice(&security_mode.to_le_bytes());
    m.extend_from_slice(&dialect.to_le_bytes());
    m.extend_from_slice(&0u16.to_le_bytes()); // NegotiateContextCount
    m.extend_from_slice(&server_guid);
    m.extend_from_slice(&[0u8; 40]); // capabilities, sizes, times, security buffer fields
    m
}

/// SMB2 `SESSION_SETUP` request carrying `blob` (the GSS/NTLMSSP security token).
pub fn smb2_session_setup_request(blob: &[u8]) -> Vec<u8> {
    let mut m = smb2_header(0x0001, 0, 0);
    let base = m.len();
    let sec_offset = u16::try_from(base + 24).expect("offset fits");
    let sec_len = u16::try_from(blob.len()).expect("blob fits");
    m.extend_from_slice(&25u16.to_le_bytes()); // StructureSize
    m.push(0); // Flags
    m.push(0); // SecurityMode
    m.extend_from_slice(&0u32.to_le_bytes()); // Capabilities
    m.extend_from_slice(&0u32.to_le_bytes()); // Channel
    m.extend_from_slice(&sec_offset.to_le_bytes());
    m.extend_from_slice(&sec_len.to_le_bytes());
    m.extend_from_slice(&0u64.to_le_bytes()); // PreviousSessionId
    m.extend_from_slice(blob);
    m
}

/// SMB2 `SESSION_SETUP` response with `status` carrying `blob`.
pub fn smb2_session_setup_response(status: u32, blob: &[u8]) -> Vec<u8> {
    let mut m = smb2_header(0x0001, FLAG_RESPONSE, status);
    let base = m.len();
    let sec_offset = u16::try_from(base + 8).expect("offset fits");
    let sec_len = u16::try_from(blob.len()).expect("blob fits");
    m.extend_from_slice(&9u16.to_le_bytes()); // StructureSize
    m.extend_from_slice(&0u16.to_le_bytes()); // SessionFlags
    m.extend_from_slice(&sec_offset.to_le_bytes());
    m.extend_from_slice(&sec_len.to_le_bytes());
    m.extend_from_slice(blob);
    m
}

/// A 32-byte SMB1 header for `command` (response flag set when `response`).
fn smb1_header(command: u8, response: bool) -> Vec<u8> {
    let mut h = Vec::with_capacity(32);
    h.extend_from_slice(b"\xffSMB");
    h.push(command);
    h.extend_from_slice(&0u32.to_le_bytes()); // status
    h.push(if response { 0x80 } else { 0x00 }); // flags
    h.extend_from_slice(&0u16.to_le_bytes()); // flags2
    h.extend_from_slice(&0u16.to_le_bytes()); // pid high
    h.extend_from_slice(&[0u8; 8]); // security features
    h.extend_from_slice(&0u16.to_le_bytes()); // reserved
    h.extend_from_slice(&0u16.to_le_bytes()); // tid
    h.extend_from_slice(&0u16.to_le_bytes()); // pid low
    h.extend_from_slice(&0u16.to_le_bytes()); // uid
    h.extend_from_slice(&0u16.to_le_bytes()); // mid
    debug_assert_eq!(h.len(), 32);
    h
}

/// Minimal SMB1 `SMB_COM_NEGOTIATE` response (the analyzer only keys on the command).
pub fn smb1_negotiate_response() -> Vec<u8> {
    let mut m = smb1_header(0x72, true);
    m.push(1); // word count
    m.extend_from_slice(&0u16.to_le_bytes()); // one word
    m.extend_from_slice(&0u16.to_le_bytes()); // byte count
    m
}

/// SMB1 `SMB_COM_NEGOTIATE` request offering `dialects` (MS-CIFS 2.2.4.52.1).
pub fn smb1_negotiate_request(dialects: &[&str]) -> Vec<u8> {
    let mut m = smb1_header(0x72, false);
    m.push(0); // word count
    let mut bytes = Vec::new();
    for d in dialects {
        bytes.push(0x02);
        bytes.extend_from_slice(d.as_bytes());
        bytes.push(0);
    }
    m.extend_from_slice(
        &u16::try_from(bytes.len())
            .expect("byte count fits")
            .to_le_bytes(),
    );
    m.extend(bytes);
    m
}

/// SMB1 `SMB_COM_NEGOTIATE` response in the NT LM 0.12 form (`WordCount` 17, MS-SMB 2.2.4.5.2):
/// dialect index, `SecurityMode` (0x04 signing enabled, 0x08 required); with `guid`, extended
/// security (capability bit and server GUID, no blob), else an 8-byte challenge followed by the
/// domain name.
pub fn smb1_negotiate_response_nt(
    index: u16,
    security_mode: u8,
    guid: Option<[u8; 16]>,
) -> Vec<u8> {
    let mut m = smb1_header(0x72, true);
    m.push(17); // word count
    m.extend_from_slice(&index.to_le_bytes());
    m.push(security_mode);
    m.extend_from_slice(&50u16.to_le_bytes()); // MaxMpxCount
    m.extend_from_slice(&1u16.to_le_bytes()); // MaxNumberVcs
    m.extend_from_slice(&16_644u32.to_le_bytes()); // MaxBufferSize
    m.extend_from_slice(&65_536u32.to_le_bytes()); // MaxRawSize
    m.extend_from_slice(&0u32.to_le_bytes()); // SessionKey
    let caps: u32 = 0x0000_f3fd | if guid.is_some() { 0x8000_0000 } else { 0 };
    m.extend_from_slice(&caps.to_le_bytes());
    m.extend_from_slice(&0u64.to_le_bytes()); // SystemTime
    m.extend_from_slice(&0u16.to_le_bytes()); // ServerTimeZone
    let data = if let Some(g) = guid {
        m.push(0); // ChallengeLength
        g.to_vec()
    } else {
        m.push(8); // ChallengeLength
        let mut d = vec![0x11; 8];
        d.extend_from_slice(b"WORKGROUP\0");
        d
    };
    m.extend_from_slice(
        &u16::try_from(data.len())
            .expect("byte count fits")
            .to_le_bytes(),
    );
    m.extend(data);
    m
}

/// SMB1 `SMB_COM_SESSION_SETUP_ANDX` request with extended security carrying `blob` (`WordCount` 12).
pub fn smb1_session_setup_andx_request(blob: &[u8]) -> Vec<u8> {
    let mut m = smb1_header(0x73, false);
    m.push(12); // word count
    m.extend_from_slice(&[0xff, 0x00]); // AndXCommand, AndXReserved
    m.extend_from_slice(&0u16.to_le_bytes()); // AndXOffset
    m.extend_from_slice(&4356u16.to_le_bytes()); // MaxBufferSize
    m.extend_from_slice(&50u16.to_le_bytes()); // MaxMpxCount
    m.extend_from_slice(&0u16.to_le_bytes()); // VcNumber
    m.extend_from_slice(&0u32.to_le_bytes()); // SessionKey
    let blob_len = u16::try_from(blob.len()).expect("blob fits");
    m.extend_from_slice(&blob_len.to_le_bytes()); // SecurityBlobLength
    m.extend_from_slice(&0u32.to_le_bytes()); // Reserved
    m.extend_from_slice(&0u32.to_le_bytes()); // Capabilities
    let byte_count = u16::try_from(blob.len()).expect("byte count fits");
    m.extend_from_slice(&byte_count.to_le_bytes());
    m.extend_from_slice(blob);
    m
}

// ---- file commands (MS-SMB2 2.2.9 to 2.2.22, 2.2.39, 2.2.41) ---------------------------------

/// Fields of an SMB2 header that the file commands vary.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Head {
    pub message_id: u64,
    pub tree_id: u32,
    pub session_id: u64,
    pub status: u32,
    /// Part of a compound chain reusing the previous file (`SMB2_FLAGS_RELATED_OPERATIONS`).
    pub related: bool,
    /// Credits charged (large reads and writes charge one per 64 KiB).
    pub credit_charge: u16,
}

impl Head {
    pub fn new(message_id: u64, tree_id: u32, session_id: u64) -> Self {
        Self {
            message_id,
            tree_id,
            session_id,
            ..Self::default()
        }
    }

    #[must_use]
    pub fn with_status(mut self, status: u32) -> Self {
        self.status = status;
        self
    }

    #[must_use]
    pub fn related(mut self) -> Self {
        self.related = true;
        self
    }

    #[must_use]
    pub fn with_credit_charge(mut self, charge: u16) -> Self {
        self.credit_charge = charge;
        self
    }

    fn bytes(&self, command: u16, response: bool) -> Vec<u8> {
        let mut flags = if response { FLAG_RESPONSE } else { 0 };
        if self.related {
            flags |= 0x0000_0004;
        }
        let mut h = Vec::with_capacity(64);
        h.extend_from_slice(b"\xfeSMB");
        h.extend_from_slice(&64u16.to_le_bytes());
        h.extend_from_slice(&self.credit_charge.to_le_bytes());
        h.extend_from_slice(&(if response { self.status } else { 0 }).to_le_bytes());
        h.extend_from_slice(&command.to_le_bytes());
        h.extend_from_slice(&1u16.to_le_bytes());
        h.extend_from_slice(&flags.to_le_bytes());
        h.extend_from_slice(&0u32.to_le_bytes()); // NextCommand, set by `compound`
        h.extend_from_slice(&self.message_id.to_le_bytes());
        h.extend_from_slice(&0u32.to_le_bytes());
        h.extend_from_slice(&self.tree_id.to_le_bytes());
        h.extend_from_slice(&self.session_id.to_le_bytes());
        h.extend_from_slice(&[0u8; 16]);
        h
    }
}

/// SMB2 file handle (persistent, volatile).
pub type FileId = (u64, u64);

/// The placeholder file of a related compound message.
pub const RELATED_FILE: FileId = (u64::MAX, u64::MAX);

/// `STATUS_PENDING`, `STATUS_END_OF_FILE`, `STATUS_ACCESS_DENIED`.
pub const STATUS_PENDING: u32 = 0x0000_0103;
pub const STATUS_END_OF_FILE: u32 = 0xC000_0011;
pub const STATUS_ACCESS_DENIED: u32 = 0xC000_0022;

fn push_file_id(m: &mut Vec<u8>, id: FileId) {
    m.extend_from_slice(&id.0.to_le_bytes());
    m.extend_from_slice(&id.1.to_le_bytes());
}

fn u16_len(n: usize) -> u16 {
    u16::try_from(n).expect("fits in u16")
}

/// `TREE_CONNECT` request for `path` (`\\server\share`).
pub fn tree_connect_request(head: Head, path: &str) -> Vec<u8> {
    let mut m = head.bytes(0x0003, false);
    let name = utf16(path);
    m.extend_from_slice(&9u16.to_le_bytes());
    m.extend_from_slice(&0u16.to_le_bytes()); // Flags
    m.extend_from_slice(&72u16.to_le_bytes()); // PathOffset
    m.extend_from_slice(&u16_len(name.len()).to_le_bytes());
    m.extend_from_slice(&name);
    m
}

/// `TREE_CONNECT` response of a share of `share_type` (1 disk, 2 pipe, 3 print); the tree id is
/// in `head`.
pub fn tree_connect_response(head: Head, share_type: u8) -> Vec<u8> {
    let mut m = head.bytes(0x0003, true);
    m.extend_from_slice(&16u16.to_le_bytes());
    m.push(share_type);
    m.push(0);
    m.extend_from_slice(&0u32.to_le_bytes()); // ShareFlags
    m.extend_from_slice(&0u32.to_le_bytes()); // Capabilities
    m.extend_from_slice(&0x001f_01ffu32.to_le_bytes()); // MaximalAccess
    m
}

/// `CREATE` request opening `name` (relative to the share) with `disposition`
/// (1 `FILE_OPEN`, 5 `FILE_OVERWRITE_IF`...).
pub fn create_request(head: Head, name: &str, disposition: u32) -> Vec<u8> {
    let mut m = head.bytes(0x0005, false);
    let name = utf16(name);
    m.extend_from_slice(&57u16.to_le_bytes());
    m.push(0); // SecurityFlags
    m.push(0); // RequestedOplockLevel
    m.extend_from_slice(&2u32.to_le_bytes()); // ImpersonationLevel
    m.extend_from_slice(&0u64.to_le_bytes()); // SmbCreateFlags
    m.extend_from_slice(&0u64.to_le_bytes()); // Reserved
    m.extend_from_slice(&0x0012_0089u32.to_le_bytes()); // DesiredAccess
    m.extend_from_slice(&0x80u32.to_le_bytes()); // FileAttributes
    m.extend_from_slice(&7u32.to_le_bytes()); // ShareAccess
    m.extend_from_slice(&disposition.to_le_bytes());
    m.extend_from_slice(&0x40u32.to_le_bytes()); // CreateOptions: FILE_NON_DIRECTORY_FILE
    m.extend_from_slice(&120u16.to_le_bytes()); // NameOffset
    m.extend_from_slice(&u16_len(name.len()).to_le_bytes());
    m.extend_from_slice(&0u32.to_le_bytes()); // CreateContextsOffset
    m.extend_from_slice(&0u32.to_le_bytes()); // CreateContextsLength
    if name.is_empty() {
        m.push(0);
    } else {
        m.extend_from_slice(&name);
    }
    m
}

/// `CREATE` response: `file` opened, of size `end_of_file`, a directory when `directory`.
pub fn create_response(head: Head, file: FileId, end_of_file: u64, directory: bool) -> Vec<u8> {
    let mut m = head.bytes(0x0005, true);
    m.extend_from_slice(&89u16.to_le_bytes());
    m.push(0); // OplockLevel
    m.push(0); // Flags
    m.extend_from_slice(&1u32.to_le_bytes()); // CreateAction: FILE_OPENED
    for _ in 0..4 {
        m.extend_from_slice(&FILETIME.to_le_bytes()); // creation, access, write, change
    }
    m.extend_from_slice(&end_of_file.next_multiple_of(4096).to_le_bytes()); // AllocationSize
    m.extend_from_slice(&end_of_file.to_le_bytes());
    m.extend_from_slice(&(if directory { 0x10u32 } else { 0x20 }).to_le_bytes());
    m.extend_from_slice(&0u32.to_le_bytes());
    push_file_id(&mut m, file);
    m.extend_from_slice(&0u32.to_le_bytes());
    m.extend_from_slice(&0u32.to_le_bytes());
    m
}

/// 2026-12-01 00:00:00 UTC as a Windows `FILETIME` (100 ns since 1601).
const FILETIME: u64 = 134_090_208_000_000_000;

/// `CREATE` response opening a named pipe: no times, `FILE_ATTRIBUTE_NORMAL`.
pub fn create_response_pipe(head: Head, file: FileId) -> Vec<u8> {
    let mut m = create_response(head, file, 0, false);
    m[72..104].fill(0);
    m[120..124].copy_from_slice(&0x80u32.to_le_bytes());
    m
}

/// An error response (`status` in `head`): `ErrorResponse`, `StructureSize` 9.
pub fn error_response(head: Head, command: u16) -> Vec<u8> {
    let mut m = head.bytes(command, true);
    m.extend_from_slice(&9u16.to_le_bytes());
    m.extend_from_slice(&[0u8; 6]);
    m.push(0);
    m
}

/// `READ` request of `length` bytes at `offset` of `file`.
pub fn read_request(head: Head, file: FileId, offset: u64, length: u32) -> Vec<u8> {
    let mut m = head.bytes(0x0008, false);
    m.extend_from_slice(&49u16.to_le_bytes());
    m.push(0x50); // Padding
    m.push(0); // Flags
    m.extend_from_slice(&length.to_le_bytes());
    m.extend_from_slice(&offset.to_le_bytes());
    push_file_id(&mut m, file);
    m.extend_from_slice(&1u32.to_le_bytes()); // MinimumCount
    m.extend_from_slice(&0u32.to_le_bytes()); // Channel
    m.extend_from_slice(&0u32.to_le_bytes()); // RemainingBytes
    m.extend_from_slice(&0u16.to_le_bytes());
    m.extend_from_slice(&0u16.to_le_bytes());
    m.push(0); // Buffer
    m
}

/// `READ` response carrying `data` (at offset 0x50 of the message).
pub fn read_response(head: Head, data: &[u8]) -> Vec<u8> {
    let mut m = head.bytes(0x0008, true);
    m.extend_from_slice(&17u16.to_le_bytes());
    m.push(0x50); // DataOffset
    m.push(0);
    m.extend_from_slice(&u32::try_from(data.len()).expect("fits").to_le_bytes());
    m.extend_from_slice(&0u32.to_le_bytes()); // DataRemaining
    m.extend_from_slice(&0u32.to_le_bytes()); // Reserved2
    m.extend_from_slice(data);
    m
}

/// `WRITE` request of `data` at `offset` of `file` (data at offset 0x70 of the message).
pub fn write_request(head: Head, file: FileId, offset: u64, data: &[u8]) -> Vec<u8> {
    let mut m = head.bytes(0x0009, false);
    m.extend_from_slice(&49u16.to_le_bytes());
    m.extend_from_slice(&0x70u16.to_le_bytes()); // DataOffset
    m.extend_from_slice(&u32::try_from(data.len()).expect("fits").to_le_bytes());
    m.extend_from_slice(&offset.to_le_bytes());
    push_file_id(&mut m, file);
    m.extend_from_slice(&0u32.to_le_bytes()); // Channel
    m.extend_from_slice(&0u32.to_le_bytes()); // RemainingBytes
    m.extend_from_slice(&0u16.to_le_bytes());
    m.extend_from_slice(&0u16.to_le_bytes());
    m.extend_from_slice(&0u32.to_le_bytes()); // Flags
    m.extend_from_slice(data);
    m
}

/// `WRITE` response acknowledging `count` bytes.
pub fn write_response(head: Head, count: u32) -> Vec<u8> {
    let mut m = head.bytes(0x0009, true);
    m.extend_from_slice(&17u16.to_le_bytes());
    m.extend_from_slice(&0u16.to_le_bytes());
    m.extend_from_slice(&count.to_le_bytes());
    m.extend_from_slice(&0u32.to_le_bytes());
    m.extend_from_slice(&0u32.to_le_bytes());
    m
}

/// `SET_INFO` request setting the end of `file` to `size` (`FileEndOfFileInformation`).
pub fn set_end_of_file(head: Head, file: FileId, size: u64) -> Vec<u8> {
    let mut m = head.bytes(0x0011, false);
    m.extend_from_slice(&33u16.to_le_bytes());
    m.push(1); // InfoType: file
    m.push(0x14); // FileEndOfFileInformation
    m.extend_from_slice(&8u32.to_le_bytes()); // BufferLength
    m.extend_from_slice(&96u16.to_le_bytes()); // BufferOffset
    m.extend_from_slice(&0u16.to_le_bytes());
    m.extend_from_slice(&0u32.to_le_bytes()); // AdditionalInformation
    push_file_id(&mut m, file);
    m.extend_from_slice(&size.to_le_bytes());
    m
}

/// `CLOSE` request of `file`, asking for its final attributes.
pub fn close_request(head: Head, file: FileId) -> Vec<u8> {
    let mut m = head.bytes(0x0006, false);
    m.extend_from_slice(&24u16.to_le_bytes());
    m.extend_from_slice(&1u16.to_le_bytes()); // POSTQUERY_ATTRIB
    m.extend_from_slice(&0u32.to_le_bytes());
    push_file_id(&mut m, file);
    m
}

/// `CLOSE` response, with the final size when `end_of_file` is set.
pub fn close_response(head: Head, end_of_file: Option<u64>) -> Vec<u8> {
    let mut m = head.bytes(0x0006, true);
    m.extend_from_slice(&60u16.to_le_bytes());
    m.extend_from_slice(&u16::from(end_of_file.is_some()).to_le_bytes());
    m.extend_from_slice(&0u32.to_le_bytes());
    m.extend_from_slice(&[0u8; 32]); // times
    let size = end_of_file.unwrap_or(0);
    m.extend_from_slice(&size.next_multiple_of(4096).to_le_bytes());
    m.extend_from_slice(&size.to_le_bytes());
    m.extend_from_slice(&(if end_of_file.is_some() { 0x20u32 } else { 0 }).to_le_bytes());
    m
}

/// Chains `messages` into one compound PDU: each one but the last padded to 8 bytes, its
/// `NextCommand` pointing at the following one.
pub fn compound(messages: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, msg) in messages.iter().enumerate() {
        let mut msg = msg.clone();
        if i + 1 < messages.len() {
            msg.resize(msg.len().next_multiple_of(8), 0);
            let next = u32::try_from(msg.len()).expect("fits");
            msg[20..24].copy_from_slice(&next.to_le_bytes());
        }
        out.extend_from_slice(&msg);
    }
    out
}

/// An SMB3 encrypted message: transform header for `session_id` followed by `ciphertext`
/// (opaque bytes, never decrypted).
pub fn transform(session_id: u64, ciphertext: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(52 + ciphertext.len());
    m.extend_from_slice(b"\xfdSMB");
    m.extend_from_slice(&[0x5a; 16]); // Signature
    m.extend_from_slice(&[0xa5; 16]); // Nonce
    m.extend_from_slice(&u32::try_from(ciphertext.len()).expect("fits").to_le_bytes());
    m.extend_from_slice(&0u16.to_le_bytes());
    m.extend_from_slice(&1u16.to_le_bytes()); // Flags: encrypted
    m.extend_from_slice(&session_id.to_le_bytes());
    m.extend_from_slice(ciphertext);
    m
}

/// Wraps an SMB message in a NetBIOS session service header (4 bytes: type 0 + 24-bit length).
pub fn nbss(message: &[u8]) -> Vec<u8> {
    let len = u32::try_from(message.len()).expect("SMB message fits in 24 bits");
    let mut out = Vec::with_capacity(message.len() + 4);
    out.push(0);
    out.extend_from_slice(&len.to_be_bytes()[1..]);
    out.extend_from_slice(message);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenge_round_trips_offsets() {
        let m = ntlmssp_challenge([1, 2, 3, 4, 5, 6, 7, 8], "CORP");
        assert_eq!(&m[0..8], NTLMSSP_SIGNATURE);
        assert_eq!(u32::from_le_bytes([m[8], m[9], m[10], m[11]]), 2);
        assert_eq!(&m[24..32], &[1, 2, 3, 4, 5, 6, 7, 8]);
    }

    #[test]
    fn nbss_prefix_is_a_24_bit_length() {
        let framed = nbss(&[0xaa; 5]);
        assert_eq!(&framed[0..4], &[0, 0, 0, 5]);
        assert_eq!(&framed[4..], &[0xaa; 5]);
    }
}
