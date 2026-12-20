//! `gss`: GSS-API tokens (Kerberos, SPNEGO, NTLMSSP), written by hand.

use netsift_fixtures::proto::{kerberos, smb};

use super::{Out, Result, Seeds};

pub const SEEDS: Seeds = Seeds {
    handmade,
    ..Seeds::NONE
};

fn handmade(out: &mut Out) -> Result {
    let ap_req = kerberos::ap_req("CORP.EXAMPLE", &["ldap", "dc01.corp.example"]);
    let krb5 = kerberos::gss_krb5(&ap_req);
    out.put("gss", "krb5", &krb5)?;
    out.put(
        "gss",
        "spnego-krb5",
        &kerberos::spnego_init(kerberos::KRB5_OID, &krb5),
    )?;
    out.put(
        "gss",
        "spnego-ntlm",
        &kerberos::spnego_init(kerberos::NTLMSSP_OID, &smb::ntlmssp_negotiate()),
    )?;
    out.put(
        "gss",
        "spnego-resp",
        &kerberos::spnego_resp(&smb::ntlmssp_challenge([7; 8], "CORP")),
    )
}
