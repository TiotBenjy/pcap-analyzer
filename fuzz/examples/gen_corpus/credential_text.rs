//! `credential_text`: texts whose secrets are masked before storage, written by hand.

use super::{Out, Result, Seeds};

pub const SEEDS: Seeds = Seeds {
    handmade,
    ..Seeds::NONE
};

fn handmade(out: &mut Out) -> Result {
    let seeds: [(&str, &str); 6] = [
        (
            "json",
            r#"{"user":{"login":"a","password":"p"},"access_token":"t","token_type":"Bearer","a":[1,{"secret":"s"}]}"#,
        ),
        ("form", "user=a&password=p%20q&token_type=bearer&scope=x"),
        (
            "soap",
            r#"<s:Envelope><wsse:Password Type="t">p</wsse:Password><login password='q'/></s:Envelope>"#,
        ),
        (
            "graphql",
            r#"mutation { login(username: "a", password: "p\"q") { token } }"#,
        ),
        ("loose", "user=a password=two words\r\ndata={\"secret\":\"s\"}&z=1"),
        ("uri", "https://u:p@host/path?apikey=k&x=1#frag"),
    ];
    for (name, text) in seeds {
        out.put("credential_text", name, text.as_bytes())?;
    }
    Ok(())
}
