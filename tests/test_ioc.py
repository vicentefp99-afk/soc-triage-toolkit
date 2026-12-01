from soc_triage.ioc import defang, extract, refang


def values(text, **kw):
    return {(i.type, i.value) for i in extract(text, **kw)}


def test_refang_and_defang_round_trip():
    assert refang("hxxps://evil[.]example[.]com/a") == "https://evil.example.com/a"
    assert refang("user[@]mail(.)ru") == "user@mail.ru"
    assert defang("https://evil.example.com/a") == "hxxps://evil[.]example[.]com/a"


def test_extracts_each_type_once():
    text = ("Beacon to 198.51.100.23 and 198.51.100.23 again; payload hxxp://bad[.]top/x.exe; "
            "hash 098F6BCD4621D373CADE4E832627B4F6; see cve-2021-44228.")
    got = values(text)
    assert ("ipv4", "198.51.100.23") in got
    assert ("url", "http://bad.top/x.exe") in got
    assert ("domain", "bad.top") in got
    assert ("md5", "098f6bcd4621d373cade4e832627b4f6") in got
    assert ("cve", "CVE-2021-44228") in got
    assert sum(1 for t, _ in got if t == "ipv4") == 1


def test_private_addresses_are_skipped_by_default():
    text = "lateral movement from 10.0.0.5 and 192.168.1.20 to 8.8.8.8"
    assert values(text) == {("ipv4", "8.8.8.8")}
    assert ("ipv4", "10.0.0.5") in values(text, include_private_ips=True)


def test_file_names_and_code_tokens_are_not_domains():
    text = "Open invoice.docx, run script.ps1 and New-Object Net.WebClient; System.IO.File"
    assert values(text) == set()


def test_hash_lengths_do_not_overlap():
    sha256 = "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"
    got = values(f"sample {sha256}")
    assert got == {("sha256", sha256)}
