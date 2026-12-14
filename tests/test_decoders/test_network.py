import re

import pytest

import multidecoder.decoders.network as network
from multidecoder.node import Node

# IP --------------------------------------------


@pytest.mark.parametrize(
    "ip",
    [
        b"127.0.0.1",  # valid ip address
        b"123.123.123.123",  # up to three digits per group
        b"103.245.67.89",  # all digits can appear
        # Obfuscation techniques sourced from
        # https://www.hacksparrow.com/networking/many-faces-of-ip-address.html
        # but without the techniques that drop dots and dword notation.
        # Without the dots there are too many false positives.
        # octal ip address
        b"0177.0.0.01",
        b"00000000177.000.0.00000001",
        b"0177.0.0.0000001",
        b"000177.0000.00000.01",
        b"0000177.000000000000000000.00000000000.00000000001",
        b"00000000000000000000000000000000000000000000000000177.0.0.01",
        # hex ip address
        b"0x7f.0x0.0x0.0x1",
        # mixed ip address
        b"0xac.000000000000000000331.0246.174",
    ],
)
def test_IP_RE_match(ip):
    """Test that IP_RE matches expected ip addresses"""
    assert re.match(network.IP_RE, ip).end() == len(ip)


@pytest.mark.parametrize(
    "data",
    [
        # no more than 4 groups
        b"12.2.1.3.0",
        # no more than 3 digits per group
        b"1234.8.8.8",
        b"8.1234.8.8",
        b"8.8.1234.8",
        b"8.8.8.1234",
        # no extra . or missing numbers
        b"123..123.123.123",
        b"123.123..123.123",
        b"123.123.123..123",
        b"123.123.123.",
        b".123.123.123",
    ],
)
def test_IP_RE_false_positive(data):
    """Test that IP_RE does not match false positives"""
    assert re.search(network.IP_RE, data) is None


@pytest.mark.parametrize(("data", "ip"), [(b"http://8.8.8.8/something", b"8.8.8.8")])
def test_IP_RE_context(data, ip):
    """Test if IP_RE can find ip addresses in context"""
    assert re.search(network.IP_RE, data).group() == ip


def test_parse_ip():
    assert network.parse_ip(b"8.8.8.8") == Node("network.ip", b"8.8.8.8", "", 0, 7)


@pytest.mark.parametrize(
    "data",
    [
        b"<si><t>1.1.1.4</t></si>",
        b"ProductVersion\x004.0.0.1\x00",
        b"FileVersion\x004.0.0.1\x00",
        b"Version=4.0.0.1",
        b"0.0.0.0",
        b"Version\x00\x0012.3.0.1\x00",
        b"Version = 4.0.0.1",
        b"1.0.0.0",
        b"1.0.0.255",
        b"<a:t>  1.1.1.4 Section Title</a:t>",
        b"section 1.1.1.4",
        b"sec. 1.1.1.4",
        b"1.1.8.35-g8f5559c",
        b'version="1.2.0.58"',
        b'@("2.5.29.37={text}1.3.6.1.5.5.7.3.1")',
    ],
)
def test_find_ips_false_positives(data):
    assert network.find_ips(data) == []


# Domain ----------------------------------------


@pytest.mark.parametrize(
    "domain",
    [
        b"www.google.com",  # normal domain
        b"xn--bcher-kva.example",  # international domain
        b"some.website.xn--4gbrim",  # intenational top level domain
    ],
)
def test_DOMAIN_RE_match(domain):
    """Test that DOMAIN_RE matches expected domains"""
    assert re.match(network.DOMAIN_RE, domain).end() == len(domain)


@pytest.mark.parametrize(
    "domain",
    [
        b"C:\\path\\looks-like-a-domain.com",
        b"C:\\path\\looks.like.a.domain.com",
        b"date.today()",
        b"domain.com-",
        b"variable.page_load",
        b'fi.search="',
        b"variable.call(",
        b"Microsoft.Win32",
    ],
)
def test_DOMAIN_RE_false_positives(domain):
    """Test that DOMAIN_RE does not match potential false positives"""
    assert not re.search(network.DOMAIN_RE, domain)


@pytest.mark.parametrize(
    ("data", "domain"),
    [
        (b"config.edge.skype.com0", b"config.edge.skype.com"),
    ],
)
def test_DOMAIN_RE_context(data, domain):
    """Test that DOMAIN_RE matches in context"""
    assert re.search(network.DOMAIN_RE, data).group() == domain


@pytest.mark.parametrize(
    ("domain", "expected"),
    [
        (b"example.com", True),
        (b"example.notatld", False),
        (b"-example.com", False),
        (b"example-.com", False),
        (b"example..com", False),
    ],
)
def test_is_domain(domain: bytes, expected: bool):
    assert network.is_domain(domain) == expected


@pytest.mark.parametrize(
    "domain",
    [
        b"WScript.Shell",
        b"ADODB.stream",
        b"SET.NAME",
        b"WshShell.run",
        b"this.day",
        b"this.global",
        b"this.it",
        b"this.it.next",
        b"this.name",
        b"this.zone",
        b"Array.prototype.map",
        b"CompIterator.prototype.next",
        b"Date.now",
        b"NativeDate.now",
        b"String.link",
        b"string.search",
        b"String.prototype.at",
        b"util.cc",
        b"libm.so",
        b"host.name",
        b"numbers.rs",
        b"test.cc",
        b"config.cc",
        b"colors.cc",
        b"reader.cc",
        b"process.name",
        b"subprocess.call",
        b"readme.md",
        b"compile.sh",
        b"authentication.click",
        b"system.management",
        b"microsoft.powershell.security",
        b"mem.total",
        b"e.business",
        b"t.center",
        b"a.family",
        b"e.global",
        b"view.name",
        b"x.properties",
        b"sub.name",
        b"oft.com",
        b"ActiveSheet.name",
        b"welcome.do",
        b"font.name",
        b"mail.CC",
        b"Worksheet.Name",
        b"proposal.ID",
        b"arepoint.com",
        b"Details.Report",
        b"mZME.mE",
        b"Instance.Name",
        b"login.microsoft",
        b"Second.click",
        b"component.name",
        b"mman.cc",
        b"utlook.com",
        b"download.show",
        b"question.name",
        b"order.do",
        b"label.name",
        b"COM.INFO",
        b"container.image.name",
        b"bbbbb-bbbbbbbbbbbxbbbbbobbbbbrbb.bb",
        b"actor.name",
        b"TRACKERS.one",
        b"backup.sh",
        b"FOREIGN.zip",
        b"self.data",
        b"Makefile.win",
        b"i-r.top",
        b"update.zip",
        b"cluster.fit",
        b"MANIFEST.in",
    ],
)
def test_domain_is_false_positive(domain):
    assert network.domain_is_false_positive(domain)


@pytest.mark.parametrize(
    "domain",
    [
        b"microsoft.com",
        b"MICROSOFT.COM",
        b"outlook.com",
        b"Subdomain.Domain.com",
    ],
)
def test_domain_is_false_positive_real_domain(domain):
    assert not network.domain_is_false_positive(domain)


@pytest.mark.parametrize(
    ("data", "domains"),
    [
        (b"example.com", [Node("network.domain", b"example.com", "", 0, 11)]),
        (b"K.cA", []),
        (b"mailto:example.com@cyber.gc.ca", [Node("network.domain", b"cyber.gc.ca", "", 19, 30)]),
        (b"https://e\r\n\txample.com/path", [Node("network.domain", b"example.com", "split", 8, 22)]),
        (b"http://e\r\n\txample.com/path", [Node("network.domain", b"example.com", "split", 7, 21)]),
        (b"&lt;a href=&quot;krakev.cc&quot;&gt;", [Node("network.domain", b"krakev.cc", "", 17, 26)]),
        (b"https % 3A % 2F % 2Fdoi.org % 2F ", [Node("network.domain", b"doi.org", "", 20, 27)]),
        (b"https:*2F*2Fexample.org*2f", [Node("network.domain", b"example.org", "", 12, 23)]),
        (b"Firstname.Lastname=40example.com", [Node("network.domain", b"example.com", "", 21, 32)]),
        (b"username%2540example.com", [Node("network.domain", b"example.com", "", 13, 24)]),
        (b'=""http:\x00//www.or\x00acle.com\xe2/', []),
        (b"./example.com ", []),
        (b"https://example.com/c9k5y4.zip", [Node("network.domain", b"example.com", "", 8, 19)]),
        (b"/c9k5y4.zip", []),
        (b"example-domain.net@80\\something.something", [Node("network.domain", b"example-domain.net", "", 0, 18)]),
    ],
)
def test_find_domains(data, domains):
    assert network.find_domains(data) == domains


# Email -----------------------------------------


def test_email_re():
    assert re.match(network.EMAIL_RE, b"a_name@gmail.com")


# URL -------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        # -- RFC 3986 compatible --
        b"https://google.com",
        b"http://127.0.0.1",
        # Example URIs from https://en.wikipedia.org/wiki/Uniform_Resource_Identifier#Example_URIs
        b"https://john.doe@www.example.com:123/forum/questions/?tag=networking&order=newest#top",
        b"http://[2001:db8::7]/c=GB?objectClass?one",
        b"ftp://192.0.2.16:80/",
        b"http://editing.com/resource/file.php?command=checkout",
        # Basic auth
        b"https://www.google.com.account.login:.@example.com",
        b"https://@example.com",
        b"https://:@example.com",
        b"https://google.com@micrsoft.com@adobe.com@example.com/path/to?param=value1&_param=value2"
        b"&trailing_url=https%3A%2F%2Fmalicious.com",
        #
        # -- Non RFC 3986 compatible urls that still work --
        #
        # Various ip address hacks sourced from:
        # https://www.hacksparrow.com/networking/many-faces-of-ip-address.html
        # Only format 1: dotted decimal is RFC 3986 compliant but the others are widely supported
        #
        # 0-optimized
        b"http://127.1",
        b"http://192.168.1",
        # octal
        b"http://0177.0.0.01",
        b"http://00000000177.000.0.00000001",
        b"http://0177.0.0.0000001",
        b"http://000177.0000.00000.01",
        b"http://0000177.000000000000000000.00000000000.00000000001",
        b"http://00000000000000000000000000000000000000000000000000177.0.0.01",
        # hexadecimal
        b"http://0x7f.0x0.0x0.0x1",
        b"http://0x7f000001",  # dotless
        # decimal / dword
        b"http://2130706433",
        # binary, not supported by inet_aton
        # b"http://01111111000000000000000000000001",
        # mixed
        b"http://127.0.00000000000000000000000000000000001",
        b"http://00000000000000000000000000000000000000000000000000177.1",
        b"http://0x7f.1",
        b"http://127.0x1",
        b"http://172.14263982",
        b"http://0254.0xd9a6ae",
        b"http://0xac.000000000000000000331.0246.174",
        b"http://0331.14263982",
        # IPv6
        # b'http://0000000000000:0000:0000:0000:0000:00000000000000:0000:1',  # Browsers don't support this,
        b"http://[0000:0000:0000:0000:0000:0000:0000:0001]",  # but this works fine.
        b"http://[0:0:0:0:0:0:0:1]",
        b"http://[0:0:0:0::0:0:1]",
        # encoded
        b"http://%31%32%37%2E%30%2E%30%2E%31",
        b"http://[%3A%3A%31]",
        # Full percent encoded IPv6 to test length constraints.
        b"http://[%30%30%30%30%3a%30%30%30%30%3a%30%30%30%30%3a%30%30%30%30%3a"
        b"%30%30%30%30%3a%30%30%30%30%3a%30%30%30%30%3a%30%30%30%31]",
        # Browser dependent, none of these work in Firefox.
        b"http://%5B%3A%3A1%5D",  # this works in Edge, but not Chrome.
        b"http://%5B%3A%3A1]",  # This works in Chrome and Edge.
        b"http://%5B::1]",  # The colons used to have to be percent encoded in edge and chrome, but not anymore.
        b"http://[::1%5D",  # You wouldn't think this would work, but it still does on Chrome and Edge.
        b"http://[::1%5D/path",  # Even handles the rest of the url just fine.
        # Large URLs
        b"http://youtube.com" + (b"%20" * 2000) + b"@google.com",
        # UDP
        b"udp://tracker.opentrackr.org:1337/announce",
        # Curl socks examples https://ec.haxx.se/usingcurl/proxies/socks.html
        b"socks4://proxy.example.com",
        b"socks4a://proxy.example.com",
        b"socks5://proxy.example.com",
        b"socks5h://proxy.example.com",
        # Socks without version
        b"socks://proxy.example.com",
        # WebSocket
        b"ws://www.example.com",
        b"wss://www.example.com/",
        # FTP and TFTP
        b"ftp://www.example.com",
        b"tftp://example.com",
    ],
)
def test_URL_RE_matches(url):
    """Test that URL_RE matches expected URLs"""
    assert re.match(network.URL_RE, url).span() == (0, len(url))


@pytest.mark.parametrize(
    ("data", "url"),
    [
        # trailing characters tests
        (b"function('https://example.com/'){script;}", b"https://example.com/"),
        (b"full sentence with a url https://example.com/.", b"https://example.com/"),
        (
            b"part of a phrase with a url https://example.com/, still works",
            b"https://example.com/",
        ),
        (b"barefunction(https://example.com) works", b"https://example.com"),
        (b'in a string content "https://example.com"works.', b"https://example.com"),
        (b"'https://example.com/'; ", b"https://example.com/"),
        (
            b"webhook_url = 'https://discord.com/api/webhooks/1244340229192548423/hRSjv25n8leII_p1pKEJSFSIUr_dLBX0-EY8ZMW3rakLh682QX0zByEpotnryCtRfK_Z'",
            b"https://discord.com/api/webhooks/1244340229192548423/hRSjv25n8leII_p1pKEJSFSIUr_dLBX0-EY8ZMW3rakLh682QX0zByEpotnryCtRfK_Z",
        ),
    ],
)
def test_URL_RE_context(data, url):
    """Test that URL_RE correctly matches URLs in context"""
    assert re.search(network.URL_RE, data).group() == url


def test_is_url():
    assert network.is_url(b"https://some.domain.com")
    assert not network.is_url("http://www.[spoofed sender email domain]")


@pytest.mark.parametrize(
    ("data", "urls"),
    [
        (
            b" https://example.com/path'),.;still_url ",
            [
                Node(
                    "network.url",
                    b"https://example.com/path'),.;still_url",
                    "",
                    1,
                    39,
                    children=[
                        Node("network.url.scheme", b"https", "", 0, 5),
                        Node("network.domain", b"example.com", "", 8, 19),
                        Node("network.url.path", b"/path'),.;still_url", "", 19, 38),
                    ],
                )
            ],
        ),
        (
            b"                              'https://example.com/path'after_the_url",
            [
                Node(
                    "network.url",
                    b"https://example.com/path",
                    "",
                    31,
                    55,
                    children=[
                        Node("network.url.scheme", b"https", "", 0, 5),
                        Node("network.domain", b"example.com", "", 8, 19),
                        Node("network.url.path", b"/path", "", 19, 24),
                    ],
                )
            ],
        ),
        (
            b"https://example.com/path'still_the_url'",
            [
                Node(
                    "network.url",
                    b"https://example.com/path'still_the_url",
                    "",
                    0,
                    38,
                    children=[
                        Node("network.url.scheme", b"https", "", 0, 5),
                        Node("network.domain", b"example.com", "", 8, 19),
                        Node("network.url.path", b"/path'still_the_url", "", 19, 38),
                    ],
                )
            ],
        ),
        (
            b"'https://example.com",
            [
                Node(
                    "network.url",
                    b"https://example.com",
                    "",
                    1,
                    20,
                    children=[
                        Node("network.url.scheme", b"https", "", 0, 5),
                        Node("network.domain", b"example.com", "", 8, 19),
                    ],
                )
            ],
        ),
        (
            b"                    \x13https://example.com0thisisaftertheendoftheurl",
            [
                Node(
                    "network.url",
                    b"https://example.com",
                    "",
                    21,
                    40,
                    children=[
                        Node("network.url.scheme", b"https", "", 0, 5),
                        Node("network.domain", b"example.com", "", 8, 19),
                    ],
                )
            ],
        ),
        (
            b'<a href="https://journal.com/Canadian Centre for Cyber Security/My Great Article.docx">Click Here</a>',
            [
                Node(
                    "network.url",
                    b"https://journal.com/Canadian%20Centre%20for%20Cyber%20Security/My%20Great%20Article.docx",
                    "",
                    9,
                    85,
                    children=[
                        Node("network.url.scheme", b"https", "", 0, 5),
                        Node("network.domain", b"journal.com", "", 8, 19),
                        Node(
                            "network.url.path",
                            b"/Canadian Centre for Cyber Security/My Great Article.docx",
                            "",
                            19,
                            88,
                        ),
                    ],
                )
            ],
        ),
        (
            b"http://ts-ocsp.ws.symantec.com07",
            [
                Node(
                    "network.url",
                    b"http://ts-ocsp.ws.symantec.com",
                    "",
                    0,
                    30,
                    children=[
                        Node("network.url.scheme", b"http", "", 0, 4),
                        Node("network.domain", b"ts-ocsp.ws.symantec.com", "", 7, 30),
                    ],
                )
            ],
        ),
        (
            b"http://ocsp.verisign.com0;",
            [
                Node(
                    "network.url",
                    b"http://ocsp.verisign.com",
                    "",
                    0,
                    24,
                    children=[
                        Node("network.url.scheme", b"http", "", 0, 4),
                        Node("network.domain", b"ocsp.verisign.com", "", 7, 24),
                    ],
                )
            ],
        ),
        (
            b'\n\nNAME = "http://www.example.com/path/do_not0truncate"',
            [
                Node(
                    "network.url",
                    b"http://www.example.com/path/do_not0truncate",
                    "",
                    10,
                    53,
                    children=[
                        Node("network.url.scheme", b"http", "", 0, 4),
                        Node("network.domain", b"www.example.com", "", 7, 22),
                        Node("network.url.path", b"/path/do_not0truncate", "", 22, 43),
                    ],
                )
            ],
        ),
        (
            b"\x1ehttp://www.example.com/path/do0truncate",
            [
                Node(
                    "network.url",
                    b"http://www.example.com/path/do",
                    "",
                    1,
                    31,
                    children=[
                        Node("network.url.scheme", b"http", "", 0, 4),
                        Node("network.domain", b"www.example.com", "", 7, 22),
                        Node("network.url.path", b"/path/do", "", 22, 30),
                    ],
                )
            ],
        ),
    ],
)
def test_find_urls(data, urls):
    assert network.find_urls(data) == urls


@pytest.mark.parametrize(
    ("data", "nodes"),
    [
        (
            [
                b'<a href  =   "https://www.example.ca/">Test</a>',
            ],
            [
                Node(
                    "network.url",
                    b"https://www.example.ca/",
                    "",
                    14,
                    37,
                    children=[
                        Node("network.url.scheme", b"https", "", 0, 5),
                        Node("network.domain", b"www.example.ca", "", 8, 22),
                        Node(
                            "network.url.path",
                            b"/",
                            "",
                            22,
                            23,
                        ),
                    ],
                )
            ],
        ),
        (
            [
                b'<a href\r\n\r\n=\r\n\r\n"https://www.example.ca/">Test</a>',
            ],
            [
                Node(
                    "network.url",
                    b"https://www.example.ca/",
                    "",
                    17,
                    40,
                    children=[
                        Node("network.url.scheme", b"https", "", 0, 5),
                        Node("network.domain", b"www.example.ca", "", 8, 22),
                        Node(
                            "network.url.path",
                            b"/",
                            "",
                            22,
                            23,
                        ),
                    ],
                )
            ],
        ),
        (
            [
                b'<a >href="https://www.example.ca/"',
            ],
            [],
        ),
        (
            [
                b'<a href="https://www.example.ca/test1/test1-test1 tdata#ttag">Test</a>',
                b'<A href="https://www.example.ca/test1/test1-test1 tdata#ttag">Test</a>',
                b'<A hReF="https://www.example.ca/test1/test1-test1 tdata#ttag">Test</a>',
            ],
            [
                Node(
                    "network.url",
                    b"https://www.example.ca/test1/test1-test1%20tdata#ttag",
                    "",
                    9,
                    60,
                    children=[
                        Node("network.url.scheme", b"https", "", 0, 5),
                        Node("network.domain", b"www.example.ca", "", 8, 22),
                        Node(
                            "network.url.path",
                            b"/test1/test1-test1 tdata",
                            "",
                            22,
                            48,
                        ),
                        Node(
                            "network.url.fragment",
                            b"ttag",
                            "",
                            49,
                            53,
                        ),
                    ],
                )
            ],
        ),
        (
            [b'<a testattr=""href="https://www.example.ca/test1/test1-test1 tdata#ttag">Test</a>'],
            [
                Node(
                    "network.url",
                    b"https://www.example.ca/test1/test1-test1%20tdata#ttag",
                    "",
                    20,
                    71,
                    children=[
                        Node("network.url.scheme", b"https", "", 0, 5),
                        Node("network.domain", b"www.example.ca", "", 8, 22),
                        Node(
                            "network.url.path",
                            b"/test1/test1-test1 tdata",
                            "",
                            22,
                            48,
                        ),
                        Node(
                            "network.url.fragment",
                            b"ttag",
                            "",
                            49,
                            53,
                        ),
                    ],
                )
            ],
        ),
        (
            [
                b'<a href="">Test</a>',
                b"<a href=>Test</a>",
                b"<a href>Test</a>",
                b"<a>Test</a>",
            ],
            [],
        ),
        (
            [b'<a href href="http://test.com">Test</a>'],
            [
                Node(
                    "network.url",
                    b"http://test.com",
                    "",
                    14,
                    29,
                    children=[
                        Node("network.url.scheme", b"http", "", 0, 4),
                        Node("network.domain", b"test.com", "", 7, 15),
                    ],
                )
            ],
        ),
        (
            [b'<a href="http://test1.com" href="http://test2.com">Test</a>'],
            [
                Node(
                    "network.url",
                    b"http://test1.com",
                    "",
                    9,
                    25,
                    children=[
                        Node("network.url.scheme", b"http", "", 0, 4),
                        Node("network.domain", b"test1.com", "", 7, 16),
                    ],
                ),
                Node(
                    "network.url",
                    b"http://test2.com",
                    "",
                    33,
                    49,
                    children=[
                        Node("network.url.scheme", b"http", "", 0, 4),
                        Node("network.domain", b"test2.com", "", 7, 16),
                    ],
                ),
            ],
        ),
        (
            [
                b'<form action="http://test1.com">Test</a>',
                b'<fORm action="http://test1.com">Test</FORM>',
                b'<fORm aCTIon="http://test1.com">Test</FORM>',
            ],
            [
                Node(
                    "network.url",
                    b"http://test1.com",
                    "",
                    14,
                    30,
                    children=[
                        Node("network.url.scheme", b"http", "", 0, 4),
                        Node("network.domain", b"test1.com", "", 7, 16),
                    ],
                )
            ],
        ),
        (
            [
                b'<button formaction="http://test1.com">Test</button>',
            ],
            [
                Node(
                    "network.url",
                    b"http://test1.com",
                    "",
                    20,
                    36,
                    children=[
                        Node("network.url.scheme", b"http", "", 0, 4),
                        Node("network.domain", b"test1.com", "", 7, 16),
                    ],
                )
            ],
        ),
        (
            [
                b"""<A style='FONT-SIZE: 10px; FONT-FAMILY: "some family 1", "some family 2", arial' href="https://example.website/test/my directory/file.html#example.test@test.com">""",
            ],
            [
                Node(
                    "network.url",
                    b"https://example.website/test/my%20directory/file.html#example.test@test.com",
                    "",
                    87,
                    160,
                    children=[
                        Node("network.url.scheme", b"https", "", 0, 5),
                        Node("network.domain", b"example.website", "", 8, 23),
                        Node(
                            "network.url.path",
                            b"/test/my directory/file.html",
                            "",
                            23,
                            53,
                        ),
                        Node(
                            "network.url.fragment",
                            b"example.test@test.com",
                            "",
                            54,
                            75,
                        ),
                    ],
                ),
            ],
        ),
        (
            [
                b'<A href="https://www.test.ca/test2/test12test2  \r\n \r\n \r\n   #example">',
            ],
            [
                Node(
                    "network.url",
                    b"https://www.test.ca/test2/test12test2%20%20%20%20%20%20%20#example",
                    "",
                    9,
                    67,
                    children=[
                        Node("network.url.scheme", b"https", "", 0, 5),
                        Node("network.domain", b"www.test.ca", "", 8, 19),
                        Node(
                            "network.url.path",
                            b"/test2/test12test2       ",
                            "",
                            19,
                            58,
                        ),
                        Node(
                            "network.url.fragment",
                            b"example",
                            "",
                            59,
                            66,
                        ),
                    ],
                )
            ],
        ),
        (
            [
                b'<A href="https://www.test.ca/test2/test12test2  \n \n \n   #example">',
            ],
            [
                Node(
                    "network.url",
                    b"https://www.test.ca/test2/test12test2%20%20%20%20%20%20%20#example",
                    "",
                    9,
                    64,
                    children=[
                        Node("network.url.scheme", b"https", "", 0, 5),
                        Node("network.domain", b"www.test.ca", "", 8, 19),
                        Node(
                            "network.url.path",
                            b"/test2/test12test2       ",
                            "",
                            19,
                            58,
                        ),
                        Node(
                            "network.url.fragment",
                            b"example",
                            "",
                            59,
                            66,
                        ),
                    ],
                )
            ],
        ),
        (
            [
                b'<A href="https://www.test.ca/test2/test12test2\n#exa\nmple">',
            ],
            [
                Node(
                    "network.url",
                    b"https://www.test.ca/test2/test12test2#example",
                    "",
                    9,
                    56,
                    children=[
                        Node("network.url.scheme", b"https", "", 0, 5),
                        Node("network.domain", b"www.test.ca", "", 8, 19),
                        Node(
                            "network.url.path",
                            b"/test2/test12test2",
                            "",
                            19,
                            37,
                        ),
                        Node(
                            "network.url.fragment",
                            b"example",
                            "",
                            38,
                            45,
                        ),
                    ],
                )
            ],
        ),
        (
            [
                b"<a href=https://testtt.ca/test12test2#atag.2@test.test.com?test=100&other=%20a>test</a>",
            ],
            [
                Node(
                    "network.url",
                    b"https://testtt.ca/test12test2#atag.2@test.test.com?test=100&other=%20a",
                    "",
                    8,
                    78,
                    children=[
                        Node("network.url.scheme", b"https", "", 0, 5),
                        Node("network.domain", b"testtt.ca", "", 8, 17),
                        Node(
                            "network.url.path",
                            b"/test12test2",
                            "",
                            17,
                            29,
                        ),
                        Node(
                            "network.url.fragment",
                            b"atag.2@test.test.com?test=100&other= a",
                            "",
                            30,
                            70,
                        ),
                    ],
                )
            ],
        ),
        (
            [
                b"<a href=https://testtt.ca/test12test2 #tdata>test</a>",
                b"<a href=https://testtt.ca/test12test2 anotherurlpart>test</a>",
            ],
            [
                Node(
                    "network.url",
                    b"https://testtt.ca/test12test2",
                    "",
                    8,
                    37,
                    children=[
                        Node("network.url.scheme", b"https", "", 0, 5),
                        Node("network.domain", b"testtt.ca", "", 8, 17),
                        Node(
                            "network.url.path",
                            b"/test12test2",
                            "",
                            17,
                            29,
                        ),
                    ],
                )
            ],
        ),
        (
            [
                b'<a href="https://%74%65%73%74.com/my folder">test</a>',
            ],
            [
                Node(
                    "network.url",
                    b"https://test.com/my%20folder",
                    "escape.percent",
                    9,
                    43,
                    children=[
                        Node("network.url.scheme", b"https", "", 0, 5),
                        Node("network.domain", b"test.com", "", 8, 16),
                        Node(
                            "network.url.path",
                            b"/my folder",
                            "",
                            24,
                            36,
                        ),
                    ],
                )
            ],
        ),
        (
            [
                b'<a href="https://example.com/my\tfolder">test</a>',
            ],
            [
                Node(
                    "network.url",
                    b"https://example.com/myfolder",
                    "",
                    9,
                    38,
                    children=[
                        Node("network.url.scheme", b"https", "", 0, 5),
                        Node("network.domain", b"example.com", "", 8, 19),
                        Node(
                            "network.url.path",
                            b"/myfolder",
                            "",
                            19,
                            28,
                        ),
                    ],
                )
            ],
        ),
        (
            [
                b'<A href="https://www.test.ca\x00/test2/test12test2\n#exa\nmple">',
            ],
            [],
        ),
        (
            [
                b"<a href=\x00\x10https://test.com>test</a>",
            ],
            [],
        ),
        (
            [
                b'<a href=" https://www.example.com/example.html ">',
            ],
            [
                Node(
                    "network.url",
                    b"https://www.example.com/example.html",
                    "",
                    9,
                    47,
                    children=[
                        Node("network.url.scheme", b"https", "", 0, 5),
                        Node("network.domain", b"www.example.com", "", 8, 23),
                        Node(
                            "network.url.path",
                            b"/example.html",
                            "",
                            23,
                            36,
                        ),
                    ],
                )
            ],
        ),
    ],
)
def test_url_from_html(data, nodes):
    for d in data:
        r = network.find_html_urls(d)
        assert len(nodes) == len(r) and all(n in r for n in nodes)
