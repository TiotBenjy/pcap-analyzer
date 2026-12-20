use std::borrow::Cow;

use super::*;

#[test]
fn sensitive_names() {
    for n in [
        "password",
        "PassWord",
        "user[password]",
        "pwd",
        "token",
        "access_token",
        "id_token",
        "api_key",
        "apiKey",
        "API-KEY",
        "client_secret",
        "key",
        "X-Amz-Signature",
        "X-Amz-Security-Token",
        "sig",
        "PHPSESSID",
        "jsessionid",
        "session",
        "j_password",
        "pass%77ord",
        "auth",
        "ticket",
        "code",
        "new_pass",
        "pass1",
        "user_pass",
        "userpass",
        "newpwd",
        "user[pwd]",
        "passcode",
        "pincode",
        "pin_code",
        "mot-de-passe",
        "kennwort",
        "contrasena",
        "contrase%C3%B1a",
        "senha",
        "wachtwoord",
        "Passwort",
        "%D0%BF%D0%B0%D1%80%D0%BE%D0%BB%D1%8C",
        "userPwd",
        "loginPwd",
        "adminPass",
        "mypass",
        "pswd",
        "otp",
        "user_otp2",
    ] {
        assert!(is_sensitive_param(n), "{n}");
    }
    for n in [
        "q",
        "user",
        "username",
        "page",
        "id",
        "author",
        "keyword",
        "monkey",
        "passenger",
        "bypass",
        "compass",
        "spin",
        "lang",
        "redirect",
        "sort",
        "state",
        "country_code",
        "zipcode",
        "sort_key",
        "Passenger",
        "overpass",
        "encompass",
        "hotpot",
    ] {
        assert!(!is_sensitive_param(n), "{n}");
    }
    // Passwords only: a token is a secret, not a password.
    for n in [
        "userPwd",
        "adminPass",
        "mypass",
        "pswd",
        "Kennwort",
        "pass_1",
    ] {
        assert!(is_password_name(n), "{n}");
    }
    for n in ["token", "api_key", "bypass", "passenger", "compass", "user"] {
        assert!(!is_password_name(n), "{n}");
    }
}

#[test]
fn a_sensitive_value_runs_to_the_next_ampersand() {
    // `;`, blanks and quotes of a password are masked with it, in a body as in a target.
    for (body, masked) in [
        ("user=bob&password=ab;cd", "user=bob&password=<masked>"),
        (
            "user=bob&password=a b&x=1",
            "user=bob&password=<masked>&x=1",
        ),
        ("pwd=a\"b&x=1", "pwd=<masked>&x=1"),
        (
            "user=bob&password=p@ss;w0rd \"x",
            "user=bob&password=<masked>",
        ),
    ] {
        assert_eq!(mask_params(body), masked, "{body}");
        let target = format!("/login?{body}");
        assert_eq!(mask_uri(&target), format!("/login?{masked}"), "{target}");
    }
    assert_eq!(
        mask_uri("/login?password=ab;cd&x=1"),
        "/login?password=<masked>&x=1"
    );
    assert_eq!(mask_uri("/login?pwd=a\"b"), "/login?pwd=<masked>");
    // A query value stops at the fragment.
    assert_eq!(mask_uri("/a?pwd=x#frag"), "/a?pwd=<masked>#frag");
    // A header value stops before the text around its URI.
    assert_eq!(
        mask_header_uri("<https://h/a?token=x>; rel=next"),
        "<https://h/a?token=<masked>>; rel=next"
    );
}

#[test]
fn long_names_are_compared_by_their_end_too() {
    let long = format!("{}_password", "x".repeat(300));
    assert!(is_sensitive_param(&long));
    assert_eq!(
        mask_uri(&format!("/a?{long}=s3cret")),
        format!("/a?{long}=<masked>")
    );
    assert!(!is_sensitive_param(&"x".repeat(300)));
}

#[test]
fn query_values_are_masked() {
    assert_eq!(
        mask_uri("/login?user=bob&password=hunter2&next=/home"),
        "/login?user=bob&password=<masked>&next=/home"
    );
    assert_eq!(
        mask_uri("http://h.test/api?API_KEY=abc&Token=x#frag"),
        "http://h.test/api?API_KEY=<masked>&Token=<masked>#frag"
    );
    // OAuth: the token in the fragment of a `Location`, the code in the query of a redirection.
    assert_eq!(
        mask_uri("https://app.test/cb#access_token=eyJ.a.b&state=1"),
        "https://app.test/cb#access_token=<masked>&state=1"
    );
    assert_eq!(
        mask_uri("/cb?code=SplxlOBeZQQYbYS6WxSbIA&state=xyz"),
        "/cb?code=<masked>&state=xyz"
    );
    // Names without value, empty values, nothing to mask: unchanged and borrowed.
    for same in [
        "/a?password&x=1",
        "/a?password=",
        "/a?q=1",
        "/a",
        "*",
        "/a?=x&&",
        "/a;b=c?x=1",
        "http://h.test/a",
        "http://bob@h.test/a",
        "https://h.test:8443/",
    ] {
        assert!(
            matches!(mask_uri(same), Cow::Borrowed(s) if s == same),
            "{same}"
        );
    }
    // A path segment that looks like a parameter without `;` is not one.
    assert_eq!(mask_uri("/password=x?pin=1234"), "/password=x?pin=<masked>");
    // A value holding `=` is masked whole.
    assert_eq!(mask_uri("/a?sig=ab==&b=2"), "/a?sig=<masked>&b=2");
    // Already masked: unchanged.
    assert!(matches!(mask_uri("/a?pwd=<masked>"), Cow::Borrowed(_)));
    assert_eq!(
        mask_params("username=bob&password=hunter2"),
        "username=bob&password=<masked>"
    );
}

#[test]
fn semicolons_separate_parameters() {
    assert_eq!(
        mask_uri("/a;jsessionid=ABC?x=1"),
        "/a;jsessionid=<masked>?x=1"
    );
    assert_eq!(
        mask_uri("/shop/cart;jsessionid=0A1B2C3D4E/item;v=2?item=1"),
        "/shop/cart;jsessionid=<masked>/item;v=2?item=1"
    );
    assert_eq!(mask_uri("/a?x=1;password=s"), "/a?x=1;password=<masked>");
    assert_eq!(mask_params("a=1;pwd=s&b=2"), "a=1;pwd=<masked>&b=2");
}

#[test]
fn authority_passwords_are_masked() {
    assert_eq!(
        mask_uri("http://bob:hunter2@h.test/a?x=1"),
        "http://bob:<masked>@h.test/a?x=1"
    );
    assert_eq!(
        mask_uri("ftp://u:pw@files.test"),
        "ftp://u:<masked>@files.test"
    );
    // An unescaped `@` in the password: the last one ends the user information.
    assert_eq!(
        mask_uri("http://u:p@ss@h.test/"),
        "http://u:<masked>@h.test/"
    );
    // A `@` after the authority is not one of it.
    assert_eq!(
        mask_uri("http://h.test/u:p@x?y=1"),
        "http://h.test/u:p@x?y=1"
    );
    // Both at once.
    assert_eq!(
        mask_uri("https://u:p@h.test/cb?token=t"),
        "https://u:<masked>@h.test/cb?token=<masked>"
    );
}

#[test]
fn values_end_before_text_around_a_uri_in_a_header() {
    assert_eq!(
        mask_header_uri("<https://h.test/a?token=abc>; rel=next"),
        "<https://h.test/a?token=<masked>>; rel=next"
    );
    assert_eq!(
        mask_header_uri("0; url=/cb?token=abc"),
        "0; url=/cb?token=<masked>"
    );
    // Every URI of a header value, with or without scheme, `sip:` too.
    assert_eq!(
        mask_header_uri("http://a:p1@h1/x http://b:p2@h2/y"),
        "http://a:<masked>@h1/x http://b:<masked>@h2/y"
    );
    assert_eq!(mask_header_uri("//u:p@h/a"), "//u:<masked>@h/a");
    assert_eq!(
        mask_header_uri("<sip:alice:pw@pbx>;expires=60"),
        "<sip:alice:<masked>@pbx>;expires=60"
    );
}

#[test]
fn every_authority_password_is_masked() {
    // A URI in the query of another.
    assert_eq!(
        mask_uri("/r?url=http://u:pw@h.test/a&x=1"),
        "/r?url=http://u:<masked>@h.test/a&x=1"
    );
    // A password holding `?` or `#`, but not a `@` of the query.
    assert_eq!(
        mask_uri("http://u:pa?ss@h.test/"),
        "http://u:<masked>@h.test/"
    );
    assert_eq!(
        mask_uri("http://u:pa#ss@h.test/"),
        "http://u:<masked>@h.test/"
    );
    assert_eq!(
        mask_uri("http://h.test:80/a?e=u@x"),
        "http://h.test:80/a?e=u@x"
    );
    // A password holding `/`.
    assert_eq!(
        mask_uri("http://u:pa/ss@h.test/"),
        "http://u:<masked>@h.test/"
    );
}

#[test]
fn hostile_text_never_panics() {
    let samples = [
        "?",
        "#",
        "&",
        "=",
        ";",
        "://",
        "://@",
        "://:@",
        "a://b:@c",
        "?=&=#=",
        "?%",
        "?%e9=1",
        "?\u{e9}t\u{e9}=1&pwd=\u{e9}",
        "?pass%=1",
        "?%70wd=x",
        ";;=;=",
        "/\u{e9};pwd=\u{e9}",
    ];
    for s in samples {
        let _ = mask_uri(s);
        let _ = mask_params(s);
        let _ = is_sensitive_param(s);
    }
    let long = "\u{e9}".repeat(200);
    assert!(!is_sensitive_param(&long));
    assert_eq!(mask_uri("?%70wd=x"), "?%70wd=<masked>");
    assert_eq!(mask_uri("/x?pwd=\u{e9}t\u{e9}&a=1"), "/x?pwd=<masked>&a=1");
    assert_eq!(mask_uri("a://b:@c"), "a://b:@c");
}

#[test]
fn form_bodies_are_recognized_by_their_shape() {
    for text in [
        "user=bob&password=x",
        "login=carol&passwd=a%20b+c\r\n",
        "grant_type=password&username=u&password=p&scope=",
        "user[name]=a&remember",
        "a=",
    ] {
        assert!(looks_like_form(text), "{text}");
    }
    for text in [
        "",
        "hello world",
        "<p>a=b</p> x",
        "{\"a\":1}",
        "a=b c",
        "=x",
        "a=b\nc=d",
        "just text",
    ] {
        assert!(!looks_like_form(text), "{text}");
    }
}

#[test]
fn token_descriptions_are_not_secrets() {
    for name in ["token_type", "Token-Type", "expires_in", "scope"] {
        assert!(!is_sensitive_param(name), "{name}");
    }
    for name in ["access_token", "token", "id_token", "refresh_token"] {
        assert!(is_sensitive_param(name), "{name}");
    }
    assert_eq!(
        mask_params("access_token=a&token_type=bearer&expires_in=60"),
        "access_token=<masked>&token_type=bearer&expires_in=60"
    );
}
