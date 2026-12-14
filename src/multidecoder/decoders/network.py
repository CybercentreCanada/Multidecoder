import binascii
import contextlib
import itertools
import socket
import string
from collections import Counter
from collections.abc import Generator
from ipaddress import AddressValueError, IPv4Address, IPv6Address
from urllib.parse import unquote_to_bytes, urlsplit

import regex as re

from multidecoder.domains import TOP_LEVEL_DOMAINS
from multidecoder.hit import match_to_hit
from multidecoder.keyword import MIXED_CASE_OBF
from multidecoder.node import Node, shift_nodes
from multidecoder.registry import decoder

# Type labels
DOMAIN_TYPE = "network.domain"
IP_TYPE = "network.ip"
EMAIL_TYPE = "network.email"
URL_TYPE = "network.url"

# Obfuscation labels
DOT_SEGMENT_OBF = "dot_segment"
IP_OBF = "ip_obfuscation"

# Regexes
_OCTET_RE = rb"(?:0x0*[a-f0-9]{1,2}|0*\d{1,3})"

# Character sets
_TEXT_CHARACTERS = set(b'\t\n\r !"#$%&\'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~')

# Specifically allowing 0 after domain names for PE strings
DOMAIN_RE = rb"(?i)(?<![-$\w.\\])(?:[a-z0-9-]+\.)+(?:xn--[a-z0-9]{4,18}|[a-z]{2,12})(?![a-z1-9.(=_-])"
EMAIL_RE = rb"(?i)\b[a-z0-9._%+-]{3,}@(" + DOMAIN_RE[4:] + rb")\b"

IP_RE = rb"(?i)(?<![\w.-])(?:" + _OCTET_RE + rb"[.]){3}" + _OCTET_RE + rb"(?![\w.=-])"

# Using some weird ranges to shorten the regex:
# $-. is $%&'()*+,-. all of which are sub-delims $&'()*+, or unreserved .-
# $-/ is the same with /
# #-/ is the same with # and /
# #-& is #-/ but stopped before '
URL_RE = (
    rb"(?i)(?:t?ftp|https?|wss?|udp|socks(?:\d[a-z]?)?)://"  # scheme
    rb"(?:[\w!$-.:;=~@]*@)?"  # userinfo
    rb"(?:(?!%5B)[%A-Z0-9.-]{4,253}|(?:\[|%5B)[%0-9A-F:]{3,117}(?:\]|%5D))"  # host
    rb"(?::[0-6]?[0-9]{1,4})?"  # port
    rb"(?:[/?#](?:[\w!#-/:;=@?~]*[\w!#-&(*+\-/:=@?~])?)?"  # path, query and fragment
    # The final char class stops urls from ending in ' ) , . or ;
    # to prevent trailing characters from being included in the url.
)

# Sourced from the following table: https://www.w3.org/TR/REC-html40/index/attributes.html
HTML_URL_ATTRIBUTES = {
    b"action",
    b"background",
    b"cite",
    b"classid",
    b"codebase",
    b"data",
    b"href",
    b"longdesc",
    b"profile",
    b"src",
    b"usemap",
    b"formaction",
    b"icon",
    b"manifest",
    b"poster",
}

# Sourced from the following table: https://www.w3.org/TR/REC-html40/index/attributes.html
HTML_URI_HOST_COMPONENTS = [
    b"FORM",
    b"BODY",
    b"BLOCKQUOTE",
    b"Q",
    b"DEL",
    b"INS",
    b"OBJECT",
    b"APPLET",
    b"A",
    b"AREA",
    b"LINK",
    b"BASE",
    b"HEAD",
    b"SCRIPT",
    b"INPUT",
    b"FRAME",
    b"IFRAME",
    b"IMG",
    b"VIDEO",
    b"TRACK",
    b"SOURCE",
    b"EMBED",
    b"COMMAND",
    b"AUDIO",
    b"SVG",
    b"BUTTON",
]

HTML_MAX_SCAN_LENGTH = 2048

HTML_ATTRIBUTE_DEF_PATTERN = re.compile(rb">|(([^\s=]+)\s*=\s*)", re.S)

HTML_COMPONENT_START_PATTERN = re.compile(b"<(" + b"|".join(HTML_URI_HOST_COMPONENTS) + b")\\s", flags=re.IGNORECASE)

# Refer to spec html standard https://www.w3.org/TR/REC-html40/intro/sgmltut.html#h-3.2.2
HTML_UNQUOTED_ATTR_VALUE_PATTERN = re.compile(rb"\s*([a-z0-9\-/:\._#@?&=%]+)", re.IGNORECASE)


# Regex validators
def is_domain(domain: bytes) -> bool:
    """Validates a potential domain.

    Checks the top level domain to ensure it is a registered top level domain.

    Args:
        domain: The domain to validate.
    Returns:
        Whether domain has a valid top level domain.
    """
    # Enforce DNS size limit (https://www.rfc-editor.org/rfc/rfc1035#section-2.3.4)
    if len(domain) > 255:
        return False
    parts = domain.split(b".")
    if len(parts) < 2:
        return False
    *labels, tld = parts
    return bool(
        all(label and len(label) <= 63 and not label.startswith(b"-") and not label.endswith(b"-") for label in labels)
        and tld.upper() in TOP_LEVEL_DOMAINS
    )


def is_ip(ip: bytes) -> bool:
    """Validates a potential IPv4 address.

    Args:
        ip: The possible ip address.
    Returns:
        Whether ip is an IPv4 address.
    """
    try:
        IPv4Address(ip.decode("ascii"))
    except (AddressValueError, UnicodeDecodeError):
        return False
    return True


def is_url(url: bytes) -> bool:
    """Validates a potential URL.

    Checks that the url has a valid scheme and a hostname.

    Args:
       url: The possible url.
    Returns:
       Whether url is a URL.
    """
    try:
        split = urlsplit(url)  # urlsplit throws ValueError if there are [] in the host but no IPv6
        split.port  # noqa: B018 urlsplit.port is a property that does validation and raises ValueError if it fails.
    except ValueError:
        return False
    hostname = split.hostname
    if not hostname:
        return False
    try:
        parse_ip(hostname)
    except ValueError:
        try:
            parse_ipv6(hostname)
        except ValueError:
            if not is_domain(hostname):
                return False

    return bool(split.hostname and split.scheme and split.scheme in (b"http", b"https", b"ftp"))


# False Positives


def domain_is_false_positive(domain: bytes) -> bool:
    """Flag common forms of dotted text that can be mistaken for domains."""
    split = domain.rsplit(b".", 1)
    if len(split) != 2:
        return True
    if not split[1].islower() and not domain.isupper():
        # All lowercase is typical for domains.
        # All uppercase may be used in contexts where lowercase letters must be avoided.
        # Mixed case is uncommon in domains, but common in identifiers.
        # For domains that chose to use camel case for readability, the tld should still be lowercase.
        # Restrict to domains with a lowercase tld and fully uppercase domains
        return True

    # Common variable roots
    root_fpos = {
        b"abbrev",
        b"account",
        b"activate",
        b"active",
        b"activesheet",
        b"activesearch",
        b"activeworkbook",
        b"actor",
        b"adodb",
        b"agent",
        b"algorithm",
        b"alias",
        b"analytic",
        b"app",
        b"append",
        b"appendreplace",
        b"application",
        b"aquota",
        b"arena",
        b"arenastring",
        b"arg",
        b"argument",
        b"array",
        b"arrayprototype",
        b"ascii",
        b"at",
        b"attribute",
        b"attrtable",
        b"authentication",
        b"backup",
        b"badge",
        b"barrier",
        b"base64",
        b"basetype",
        b"basetypefactory",
        b"basic",
        b"before",
        b"bignum",
        b"bind",
        b"blake2",
        b"boot",
        b"border",
        b"brushes",
        b"build",
        b"button",
        b"bytestream",
        b"callingworksheet",
        b"cell",
        b"cellcolor",
        b"cgroup",
        b"charconv",
        b"check",
        b"child",
        b"city",
        b"clause",
        b"clean",
        b"client",
        b"clock",
        b"cloud",
        b"cluster",
        b"code-of-conduct",
        b"cohen",
        b"color",
        b"column",
        b"com",
        b"common",
        b"compile",
        b"component",
        b"condition",
        b"config",
        b"constructor",
        b"contact",
        b"container",
        b"context",
        b"contributing",
        b"conversion",
        b"convert",
        b"cord",
        b"core",
        b"crash",
        b"crc32",
        b"crc32c",
        b"crypto",
        b"ctrl-alt-del",
        b"cur",
        b"curve25519",
        b"cycleclock",
        b"data",
        b"date",
        b"datetime",
        b"day",
        b"dci",
        b"debbugger",
        b"decimal",
        b"default",
        b"defaultsheet",
        b"defaultworksheet",
        b"deferred",
        b"delete",
        b"demangle",
        b"describe",
        b"descripter",
        b"dest",
        b"destination",
        b"destructible",
        b"detail",
        b"device",
        b"di",
        b"dimention",
        b"direction",
        b"div",
        b"division",
        b"dll",
        b"dns",
        b"document",
        b"double-to-string",
        b"downcall",
        b"download",
        b"duration",
        b"ecdh",
        b"ecos",
        b"el",
        b"electron",
        b"elem",
        b"elf",
        b"email",
        b"emergency",
        b"enduser",
        b"engine",
        b"entry",
        b"error",
        b"escape",
        b"escaping",
        b"event",
        b"eventstudy",
        b"example",
        b"exit",
        b"expr",
        b"ext",
        b"extention",
        b"faas",
        b"facility",
        b"factor",
        b"fast-dtoa",
        b"feature",
        b"feed",
        b"fence",
        b"field",
        b"file",
        b"filter",
        b"fixed-dtoa",
        b"flag",
        b"float",
        b"float32",
        b"float64",
        b"fnmatch",
        b"font",
        b"foreign",
        b"forkunsafe",
        b"format",
        b"frame",
        b"function",
        b"functionprototype",
        b"futex",
        b"gadget",
        b"geo",
        b"gettingstarted",
        b"glob",
        b"global",
        b"graph",
        b"graphcycle",
        b"graphical",
        b"grid",
        b"group",
        b"halt",
        b"hash",
        b"header",
        b"heapsort",
        b"histogram",
        b"host",
        b"http",
        b"httpd",
        b"id",
        b"identification",
        b"image",
        b"img",
        b"img1",
        b"img2",
        b"index",
        b"indicator",
        b"info",
        b"information",
        b"infostream",
        b"init",
        b"initialize",
        b"initrd-fs",
        b"initrd-root-fs",
        b"inline",
        b"input",
        b"install",
        b"installscript",
        b"instance",
        b"instant",
        b"int",
        b"int16",
        b"int32",
        b"int64",
        b"int128",
        b"interceptor",
        b"interface",
        b"ipconf",
        b"irt",
        b"issuer",
        b"it",
        b"item",
        b"item1",
        b"item2",
        b"item3",
        b"k8s",
        b"key",
        b"keydown",
        b"keyset",
        b"label",
        b"layer",
        b"layerswitcher",
        b"legacy",
        b"lexing",
        b"lhash",
        b"lib",
        b"line",
        b"lnkinfo",
        b"local-fs",
        b"local-fs-pre",
        b"location",
        b"log",
        b"logging",
        b"login",
        b"lossy",
        b"mail",
        b"makefile",
        b"manager",
        b"manifest",
        b"match",
        b"matched",
        b"mem",
        b"memfd",
        b"memutil",
        b"memory",
        b"message",
        b"metadata",
        b"metatrace",
        b"method",
        b"metric",
        b"microsoft",
        b"mman",
        b"model",
        b"mount",
        b"mutex",
        b"multi-user",
        b"myapplication",
        b"mycell",
        b"nativedate",
        b"navigator",
        b"net",
        b"netinfo",
        b"network",
        b"network-online",
        b"new",
        b"node",
        b"notification",
        b"nss",
        b"nss-lookup",
        b"nullguard",
        b"number",
        b"obj",
        b"object",
        b"observation",
        b"observer",
        b"ocr",
        b"off",
        b"offset",
        b"og",
        b"once",
        b"operation",
        b"opt",
        b"option",
        b"orchestrator",
        b"order",
        b"origin",
        b"original",
        b"originalresult",
        b"org",
        b"organization",
        b"os",
        b"oshlnk",
        b"ostringstream",
        b"other",
        b"output",
        b"package",
        b"packagejson",
        b"par",
        b"parentoffset",
        b"parser",
        b"path",
        b"pattern",
        b"pdf",
        b"pen",
        b"performance",
        b"pickle",
        b"pipe",
        b"pkey",
        b"platform",
        b"port",
        b"poweroff",
        b"preferences",
        b"printable",
        b"process",
        b"profile",
        b"program",
        b"progress",
        b"project",
        b"prop",
        b"property",
        b"proposal",
        b"proto",
        b"prtime",
        b"prtracer",
        b"question",
        b"quicksort",
        b"rand",
        b"randen",
        b"random",
        b"reader",
        b"readme",
        b"reboot",
        b"rect",
        b"rectangle",
        b"refcount",
        b"reference",
        b"remote",
        b"remote-fs",
        b"remote-fs-pre",
        b"rep",
        b"repository",
        b"request",
        b"rescue",
        b"resource",
        b"response",
        b"restore",
        b"result",
        b"ribbon",
        b"root",
        b"rpcbind",
        b"rule",
        b"runtest",
        b"rvalue",
        b"second",
        b"security",
        b"select",
        b"selection",
        b"self",
        b"sequence",
        b"serv",
        b"server",
        b"service",
        b"set",
        b"setting",
        b"severity",
        b"sha1",
        b"sha256",
        b"sha512",
        b"sheet",
        b"sheet1",
        b"sheet2",
        b"sheet3",
        b"sheet4",
        b"sheet5",
        b"sheet6",
        b"sheet7",
        b"sheet8",
        b"sheet9",
        b"shift",
        b"shortcut",
        b"shutdown",
        b"signal",
        b"signalhandler",
        b"sigpwr",
        b"simple",
        b"socket",
        b"software",
        b"source",
        b"span",
        b"spec",
        b"spinlock",
        b"src",
        b"stack",
        b"stacktrace",
        b"startup",
        b"startvscode",
        b"state",
        b"status",
        b"statusor",
        b"str",
        b"strcat",
        b"strerror",
        b"string",
        b"string-to-double",
        b"stringpiece",
        b"strlcpy",
        b"strtod",
        b"strutil",
        b"sub",
        b"subprocess",
        b"substitute",
        b"swap",
        b"symbolize",
        b"syntaxerror",
        b"sysinfo",
        b"sysinit",
        b"syslog",
        b"system",
        b"table",
        b"tactic",
        b"tagging",
        b"tail",
        b"target",
        b"task",
        b"technique",
        b"telemetry",
        b"temp",
        b"temporary",
        b"test",
        b"testdomain",
        b"thread",
        b"threat",
        b"time",
        b"time-sync",
        b"timer",
        b"timespan",
        b"timezone",
        b"title",
        b"titlebar",
        b"token",
        b"tomcat",
        b"total",
        b"trace",
        b"tracing",
        b"track",
        b"tracker",
        b"transaction",
        b"trie",
        b"try",
        b"tween",
        b"ui",
        b"uint16",
        b"uint32",
        b"uint64",
        b"umount",
        b"unix",
        b"unsafe",
        b"unscaledcycleclock",
        b"unwinder",
        b"update",
        b"upgrade",
        b"urandom",
        b"user",
        b"utf8",
        b"util",
        b"uuid",
        b"value",
        b"vba",
        b"vcl",
        b"vector",
        b"verinfo",
        b"version",
        b"versioninfo",
        b"view",
        b"visit",
        b"vlan",
        b"vlog",
        b"vulnerability",
        b"welcome",
        b"window",
        b"winapi",
        b"worksheet",
        b"workspace",
        b"workspacesclient",
        b"wrapping",
        b"wscript",
        b"wshshell",
        b"xfa",
        b"yes",
        b"zlib",
        b"zone",
    }
    reliable_tlds = {
        # Original tlds
        b"com",
        b"net",
        b"org",
        b"edu",
        b"mil",
        b"gov",
        b"arpa",
        # Country tlds, filtered for common fpos
        b"ac",
        b"ad",
        b"ae",
        b"af",
        b"ag",
        b"ai",
        b"al",
        b"am",
        b"ao",
        b"aq",
        b"ar",
        # b"as",  # common in scripts
        # b"at",  # common in scripts
        b"au",
        b"aw",
        b"ax",
        b"az",
        b"ba",
        # b"bb",  # double letter
        b"bd",
        b"be",
        b"bf",
        b"bg",
        b"bh",
        b"bi",
        b"bj",
        b"bm",
        b"bn",
        b"bo",
        b"br",
        b"bs",
        b"bt",
        b"bv",
        b"bw",
        b"by",
        b"bz",
        b"ca",
        # b"cc",  # C++ source files, mail.cc
        b"cd",
        b"cf",
        b"cg",
        b"ch",
        # b"ci",
        b"ck",
        b"cl",
        b"cm",
        b"cn",
        b"co",
        b"cr",
        b"cu",
        b"cv",
        b"cw",
        b"cx",
        b"cy",
        b"cz",
        b"de",
        b"dj",
        b"dk",
        b"dm",
        # b"do",  # Java servlet files
        b"dz",
        b"ec",
        # b"ee",  # double letter
        # b"eg",
        b"er",
        b"es",
        b"et",
        b"eu",
        b"fi",
        b"fj",
        b"fk",
        b"fm",
        b"fo",
        b"fr",
        b"ga",
        b"gb",
        b"gd",
        b"ge",
        # b"gf",
        # b"gg",  # double letter
        # b"gh",
        # b"gi",
        b"gl",
        b"gm",
        b"gn",
        b"gp",
        b"gq",
        b"gr",
        b"gs",
        b"gt",
        b"gu",
        b"gw",
        b"gy",
        b"hk",
        b"hm",
        b"hn",
        b"hr",
        b"ht",
        b"hu",
        # b"id",  # common in scripts
        b"ie",
        b"il",
        b"im",
        # b"in",  # common in scripts
        # b"io",  # common in scripts
        b"iq",
        b"ir",
        # b"is",  # common in scripts
        # b"it",  # common in scripts
        b"je",
        b"jm",
        b"jo",
        b"jp",
        b"ke",
        b"kg",
        b"kh",
        b"ki",
        b"km",
        b"kn",
        b"kp",
        b"kr",
        b"kw",
        b"ky",
        b"kz",
        b"la",
        # b"lb",
        b"lc",
        b"li",
        b"lk",
        b"lr",
        b"ls",
        b"lt",
        b"lu",
        b"lv",
        b"ly",
        b"ma",
        b"mc",
        # b"md",  # Markdown Files
        # b"me",  # common in scripts
        b"mg",
        b"mh",
        # b"mk",  # Make files
        b"ml",
        # b"mm",  # double letter
        b"mn",
        b"mo",
        b"mp",
        b"mq",
        b"mr",
        # b"ms",
        b"mt",
        b"mu",
        b"mv",
        b"mw",
        b"mx",
        b"my",
        b"mz",
        b"na",
        b"nc",
        b"ne",
        b"nf",
        b"ng",
        b"ni",
        b"nl",
        # b"no",
        b"np",
        b"nr",
        b"nu",
        b"nz",
        b"om",
        b"pa",
        b"pe",
        b"pf",
        b"pg",
        b"ph",
        b"pk",
        # b"pl",  # perl script
        # b"pm",  # perl module
        b"pn",
        b"pr",
        b"ps",
        b"pt",
        b"pw",
        # b"py",  # Python files
        b"qa",
        b"re",
        b"ro",
        # b"rs",  # Rust source files
        b"ru",
        b"rw",
        b"sa",
        b"sb",
        b"sc",
        b"sd",
        b"se",
        b"sg",
        # b"sh",  # shell script files
        b"si",
        b"sj",
        b"sk",
        b"sl",
        b"sm",
        b"sn",
        # b"so",  # Shared Object files
        b"sr",
        b"ss",
        b"st",
        b"su",
        b"sv",
        b"sx",
        b"sy",
        b"sz",
        b"tc",
        b"td",
        b"tf",
        b"tg",
        b"th",
        b"tj",
        b"tk",
        b"tl",
        b"tm",
        b"tn",
        b"to",
        b"tr",
        b"tt",
        b"tv",
        b"tw",
        b"tz",
        b"ua",
        b"ug",
        b"uk",
        b"us",
        b"uy",
        b"uz",
        b"va",
        b"vc",
        b"ve",
        b"vg",
        b"vi",
        b"vn",
        b"vu",
        b"wf",
        b"ws",
        b"ye",
        b"yt",
        b"za",
        b"zm",
        b"zw",
        # Chinsese ICANN TLDs
        b"ren",
        b"shouji",
        b"tushu",
        b"wanggou",
        b"weibo",
        b"xihuan",
        b"xin",
        # French ICANN TLDs
        b"arte",
        b"clinique",
        b"luxe",
        b"maison",
        b"moi",
        b"rsvp",
        b"sarl",
        # German ICANN tlds
        b"epost",
        b"gmbh",
        b"haus",
        b"immobilien",
        b"jetzt",
        b"kaufen",
        b"kinder",
        b"reise",
        b"reisen",
        b"schule",
        b"versicherung",
        # Hindi ICANN tlds
        b"desi",
        b"shiksha",
        # Italian ICANN tlds
        b"casa",
        b"immo",
        b"moda",
        b"voto",
        # Portuguese ICANN tlds
        b"bom",
        b"passagens"
        # Spanish ICANN tlds
        b"abogado",
        b"futbol",
        b"gratis",
        b"hoteles",
        b"juegos",
        b"ltda",
        b"soy",
        b"tienda",
        b"uno",
        b"viajes",
        b"vuelos",
        # International TLDs
        b"xn--11b4c3d",
        b"xn--1ck2e1b",
        b"xn--1qqw23a",
        b"xn--2scrj9c",
        b"xn--30rr7y",
        b"xn--3bst00m",
        b"xn--3ds443g",
        b"xn--3e0b707e",
        b"xn--3hcrj9c",
        b"xn--3pxu8k",
        b"xn--42c2d9a",
        b"xn--45br5cyl",
        b"xn--45brj9c",
        b"xn--45q11c",
        b"xn--4dbrk0ce",
        b"xn--4gbrim",
        b"xn--54b7fta0cc",
        b"xn--55qw42g",
        b"xn--55qx5d",
        b"xn--5su34j936bgsg",
        b"xn--5tzm5g",
        b"xn--6frz82g",
        b"xn--6qq986b3xl",
        b"xn--80adxhks",
        b"xn--80ao21a",
        b"xn--80aqecdr1a",
        b"xn--80asehdb",
        b"xn--80aswg",
        b"xn--8y0a063a",
        b"xn--90a3ac",
        b"xn--90ae",
        b"xn--90ais",
        b"xn--9dbq2a",
        b"xn--9et52u",
        b"xn--9krt00a",
        b"xn--b4w605ferd",
        b"xn--bck1b9a5dre4c",
        b"xn--c1avg",
        b"xn--c2br7g",
        b"xn--cck2b3b",
        b"xn--cckwcxetd",
        b"xn--cg4bki",
        b"xn--clchc0ea0b2g2a9gcd",
        b"xn--czr694b",
        b"xn--czrs0t",
        b"xn--czru2d",
        b"xn--d1acj3b",
        b"xn--d1alf",
        b"xn--e1a4c",
        b"xn--eckvdtc9d",
        b"xn--efvy88h",
        b"xn--fct429k",
        b"xn--fhbei",
        b"xn--fiq228c5hs",
        b"xn--fiq64b",
        b"xn--fiqs8s",
        b"xn--fiqz9s",
        b"xn--fjq720a",
        b"xn--flw351e",
        b"xn--fpcrj9c3d",
        b"xn--fzc2c9e2c",
        b"xn--fzys8d69uvgm",
        b"xn--g2xx48c",
        b"xn--gckr3f0f",
        b"xn--gecrj9c",
        b"xn--gk3at1e",
        b"xn--h2breg3eve",
        b"xn--h2brj9c",
        b"xn--h2brj9c8c",
        b"xn--hxt814e",
        b"xn--i1b6b1a6a2e",
        b"xn--imr513n",
        b"xn--io0a7i",
        b"xn--j1aef",
        b"xn--j1amh",
        b"xn--j6w193g",
        b"xn--jlq480n2rg",
        b"xn--jvr189m",
        b"xn--kcrx77d1x4a",
        b"xn--kprw13d",
        b"xn--kpry57d",
        b"xn--kput3i",
        b"xn--l1acc",
        b"xn--lgbbat1ad8j",
        b"xn--mgb9awbf",
        b"xn--mgba3a3ejt",
        b"xn--mgba3a4f16a",
        b"xn--mgba7c0bbn0a",
        b"xn--mgbaam7a8h",
        b"xn--mgbab2bd",
        b"xn--mgbah1a3hjkrd",
        b"xn--mgbai9azgqp6j",
        b"xn--mgbayh7gpa",
        b"xn--mgbbh1a",
        b"xn--mgbbh1a71e",
        b"xn--mgbc0a9azcg",
        b"xn--mgbca7dzdo",
        b"xn--mgbcpq6gpa1a",
        b"xn--mgberp4a5d4ar",
        b"xn--mgbgu82a",
        b"xn--mgbi4ecexp",
        b"xn--mgbpl2fh",
        b"xn--mgbt3dhd",
        b"xn--mgbtx2b",
        b"xn--mgbx4cd0ab",
        b"xn--mix891f",
        b"xn--mk1bu44c",
        b"xn--mxtq1m",
        b"xn--ngbc5azd",
        b"xn--ngbe9e0a",
        b"xn--ngbrx",
        b"xn--node",
        b"xn--nqv7f",
        b"xn--nqv7fs00ema",
        b"xn--nyqy26a",
        b"xn--o3cw4h",
        b"xn--ogbpf8fl",
        b"xn--otu796d",
        b"xn--p1acf",
        b"xn--p1ai",
        b"xn--pgbs0dh",
        b"xn--pssy2u",
        b"xn--q7ce6a",
        b"xn--q9jyb4c",
        b"xn--qcka1pmc",
        b"xn--qxa6a",
        b"xn--qxam",
        b"xn--rhqv96g",
        b"xn--rovu88b",
        b"xn--rvc1e0am3e",
        b"xn--s9brj9c",
        b"xn--ses554g",
        b"xn--t60b56a",
        b"xn--tckwe",
        b"xn--tiq49xqyj",
        b"xn--unup4y",
        b"xn--vermgensberater-ctb",
        b"xn--vermgensberatung-pwb",
        b"xn--vhquv",
        b"xn--vuq861b",
        b"xn--w4r85el8fhu5dnra",
        b"xn--w4rs40l",
        b"xn--wgbh1c",
        b"xn--wgbl6a",
        b"xn--xhq521b",
        b"xn--xkc2al3hye2a",
        b"xn--xkc2dl3a5ee0h",
        b"xn--y9a3aq",
        b"xn--yfro4i67o",
        b"xn--ygbi2ammx",
        b"xn--zfr164b",
    }

    def check_root(root: bytes, root_fpos: set[bytes]) -> bool:
        """Check normalized verisons of root against root_fpos."""
        if root.endswith(b"s") and root[:-1] in root_fpos:
            # Regular English Plurals
            return True
        return root in root_fpos

    def freq_of_most_common(data: bytes) -> float:
        """Get the frequency of the most common character."""
        counts = Counter(data)
        most_common_count = counts.most_common(1)[0][1]
        return most_common_count / len(data)

    domain_lower = domain.lower()
    split = domain_lower.split(b".")  # lowering then splitting is faster than lowering each segment
    tld = split[-1]
    root = split[0]
    return bool(
        len(root) < 3  # difficult to register, common variable names
        or root == b"this"  # common variable name in javascript
        or (domain_lower.startswith(b"lib") and tld == b"so")  # ELF false positive
        or (check_root(root, root_fpos) and tld not in reliable_tlds)  # variable attribute
        or (tld == b"next" and b"iterator" in domain_lower)  # Iterator not domain
        or (len(split) == 3 and split[1] == b"prototype" and len(root) < 3 and len(tld) < 3)  # javascript pattern
        or domain_lower.endswith(b"prototype.at")
        or (len(root) == 3 and root[1] == ord("-"))  # Minified Javascript false positive
        or b"icrosoft.com".endswith(domain_lower)  # Truncated microsoft.com
        or b"harepoint.com".endswith(domain_lower)  # Truncated sharepoint.com
        or b"utlook.com".endswith(domain_lower)  # Truncated outlook.com
        or freq_of_most_common(domain_lower) > 0.6  # Junk or padded data
    )


def extract_html_attribute_value(data: bytes, start_index: int) -> tuple[bytes | None, int, int]:
    if start_index >= len(data):
        return None, start_index, 0

    accepted_quotes = b"\"'`"
    block_url_starts = string.punctuation.encode()

    delim = bytes([data[start_index]])

    if delim in accepted_quotes:
        # A valid container / delimiter character is used.
        m = re.match(rb"(\r|\n|\t|[^\p{C}" + delim + rb"])*" + delim, data, re.S, start_index + 1)

        if m:
            return data[start_index + 1 : m.end() - 1], m.end(), 1
    elif delim.isascii() and delim not in block_url_starts:
        # The text is not contained in quotes. The end is implicitly defined by parsing pattern.
        contents = HTML_UNQUOTED_ATTR_VALUE_PATTERN.match(data, start_index)

        if contents:
            return contents.group(1), contents.end(), 0

    return None, start_index, 0


def find_html_attribute_urls(data: bytes, offset: int) -> Generator[tuple[bytes, int, int], None, None]:
    cursor = offset

    while True:
        # If we exceed a certain seek, short-circuit as this may not be valid html
        match = HTML_ATTRIBUTE_DEF_PATTERN.search(data, cursor, cursor + HTML_MAX_SCAN_LENGTH)

        if not match:
            break

        token = match.group()

        # If matched >, we have hit the end of the html component.
        if token[0] == ord(">"):
            break

        attr_val_begin = match.end()

        attr_name = match.group(2)
        attr_value, end_index, delim_len = extract_html_attribute_value(data, attr_val_begin)

        # Parsing failed to extract an attribute. Parsing has broken, and we must terminate (malformed html)
        if attr_value is None:
            break

        attr_val_begin += delim_len
        attr_val_end = end_index - delim_len

        # If value is non-empty and the name is identified, report the url.
        if attr_value and attr_name.lower() in HTML_URL_ATTRIBUTES and is_url(attr_value):
            yield attr_value, attr_val_begin, attr_val_end

        cursor = end_index


# Decoders


@decoder
def find_html_urls(data: bytes) -> list[Node]:
    """Find urls from html components"""

    def construct_node(url: bytes, start: int, end: int) -> Node:
        url = _fix_whitespace(url)
        return Node(URL_TYPE, *normalize_percent_encoding(url), start, end, children=parse_url(url))

    urls = (find_html_attribute_urls(data, c.end()) for c in HTML_COMPONENT_START_PATTERN.finditer(data))

    return [construct_node(*u) for u in itertools.chain(*urls)]


@decoder
def find_domains(data: bytes) -> list[Node]:
    """Find domains in data"""
    out = []
    for match in re.finditer(DOMAIN_RE, data):
        domain = match.group()
        start, end = match.span()
        obfuscation = ""

        preceeding_character = chr(data[start - 1]) if start != 0 else None
        next_character = chr(data[end]) if end < len(data) else None

        if preceeding_character == "/" and (start < 2 or data[start - 2] != ord("/")):
            continue  # filename not domain

        if next_character == "@" and end + 1 < len(data) and chr(data[end + 1]).isalpha():
            continue  # email username, not domain

        if (
            preceeding_character
            and preceeding_character in "\x00\n\t\r"
            and (url_match := re.match(rb"(?ir)https?:[\x00\r\n\t]*//([\x00\r\n\ta-z0-9.-]+)", data, endpos=start))
        ):
            if next_character == "/":
                # We know both the start and end of the domain
                start = url_match.start(1)
                domain = data[start:end].translate(bytes(range(256)), delete=b"\x00\r\n\t")
                obfuscation = "split"
            else:
                # We know where the domain starts, but we can't be sure where it ends, discard
                continue

        # Check if the preceeding character where this domain was found in the data is a "%"
        # Some of the URL encoding might be stuck to the domain that was found via regex.
        elif re.match(rb"(?ir)(?:[%*=]\s?3A|:)\s?[%*=]\s?2F\s?[%*=]\s?2F", data, endpos=start + 2) or data[
            start - 1 : start + 2
        ] in (b"%40", b"=40"):
            # If it is, we need to remove the trailing characters that follow as that's not part of the actual domain.
            domain = domain[2:]
            start = start + 2
        elif data[start - 1 : start + 4] == b"%2540":
            domain = domain[4:]
            start = start + 4

        if not is_domain(domain) or len(domain) < 7:
            continue
        if domain_is_false_positive(domain):
            continue
        out.append(Node(DOMAIN_TYPE, domain, obfuscation, start, end))
    return out


@decoder
def find_emails(data: bytes) -> list[Node]:
    """Find email addresses in data"""
    return [match_to_hit(EMAIL_TYPE, match) for match in re.finditer(EMAIL_RE, data) if is_domain(match.group(1))]


@decoder
def find_ips(data: bytes) -> list[Node]:
    """Find ip addresses in data"""
    out = []
    for match in re.finditer(IP_RE, data):
        try:
            ip = parse_ip(match.group())
        except ValueError:
            continue  # Not an ip address
        if ip.value == b"0.0.0.0":
            continue
        if ip.value.endswith((b".0", b".255")):
            continue  # Class C network identifier or broadcast address
        if ip.value != b"127.0.0.1" and len(ip.value.split(b".")[1]) == 1:
            continue  # More likely to be a version number than an ip address
        ip.shift(match.start())
        prefix = data[ip.start - 1 :: -1]
        if re.match(rb"\s*>t(?::\w+)?<", prefix):
            continue  # xml section numbering
        if re.match(rb"(?i)\s+(?:noit|[.])ces", prefix):
            continue  # section number
        offset = data.rfind(b"ersion", max(ip.start - 10, 0), ip.start)
        if offset >= 0 and re.match(rb'[\x00=\s"]+$', data[offset + 6 : ip.start]):
            continue  # version number, not an ip address
        out.append(ip)
    return out


@decoder
def find_urls(data: bytes) -> list[Node]:
    """Find URLs in data"""
    # Todo: blunt hack to approximate context
    # need to do actual context aware search
    contexts = {
        ord("'"): ord("'"),
        ord("("): ord(")"),
    }
    out = []
    for match in re.finditer(URL_RE, data):
        group = match.group()
        start, end = match.span()
        prev = data[start - 1]
        next_chr = data[end + 1] if end + 1 < len(data) else None
        if start == 0:
            # Check for pascal 0 in strings that have been ascii extracted
            if group.count(b"/") == 2:
                tld = group.rsplit(b".", 1)[-1]
                pascal_0 = tld.find(b"0")
                if pascal_0 > -1 and tld[:pascal_0].upper() in TOP_LEVEL_DOMAINS:
                    end = end - len(tld) + pascal_0
                    group = group[:end]
        elif group[prev : prev + 1] == b"0" and not _is_text(data[max(start - 10,0) : start]):
            # Pascal string in PE file
            end = start + prev
            group = group[:prev]
        elif prev in contexts:
            close = group.find(contexts[prev])
            if close > -1:
                end = start + close
                group = group[:close]
        elif next_chr and prev == ord('"') and prev != next_chr:
            # URL is part of a quoted string but not the whole string was extracted
            # Common for XML or HTML files
            match = re.match(rb'[a-zA-Z0-9\s\.\/]+"', data, pos=end)
            if match:
                end = match.end() - 1
                group = data[start:end]
        if not is_url(group):
            continue
        group = _fix_whitespace(group)
        out.append(
            Node(
                URL_TYPE,
                *normalize_percent_encoding(group),
                start,
                end,
                children=parse_url(group),
            )
        )
    return out


def parse_ip(ip: bytes) -> Node:
    """Parses an IPv4 address.

    Args:
        ip: The IPv4 address as a utf-8 encoded string of a represetation accepted by socket.inet_aton.
    Returns:
        A node with the normalized IPv4 address as it's value.
    """
    try:
        address = IPv4Address(socket.inet_aton(ip.decode()))
    except (OSError, AddressValueError, UnicodeDecodeError) as ex:
        raise ValueError(f"{ip!r} is not an IPv4 address") from ex
    compressed = address.compressed.encode()
    return Node(
        IP_TYPE,
        compressed,
        IP_OBF if compressed != ip else "",
        0,
        len(ip),
    )


def parse_ipv6(ip: bytes) -> Node:
    """Parses an IPv6 address.

    Args:
        ip: The IPv6 address as a utf-8 encoded string of a represetation accepted by socket.inet_pton.
    Returns:
        A node with the normalized IPv6 address as it's value.
    """
    try:
        address = IPv6Address(socket.inet_pton(socket.AF_INET6, ip.decode()))
    except (OSError, AddressValueError, UnicodeDecodeError) as ex:
        raise ValueError(f"{ip!r} is not an IPv6 address") from ex
    return Node(
        "network.ipv6",
        address.compressed.encode(),
        IP_OBF if address.compressed.encode() != ip else "",
        0,
        len(ip),
    )


def parse_url(url_text: bytes) -> list[Node]:
    """Parses a url into a decoding tree.

    The url is separated into parts:
    - scheme
    - username
    - password
    - host (ip or domain)
    - path
    - query
    - fragment
    Each part is decoded and added as a child if it is present in the url.

    This function should only be used if a decoding tree is necessary.
    The standard library urllib.path.urlsplit is prefered if separating a url
    into subparts is all that is required. If splitting and decoding is required,
    consider using urlsplit then unquote_to_bytes to remove percent encoding
    and one of the host specific parsers (parse_ip, parse_ipv6) if necessary.
    """
    out = []
    # Parse the url
    offset = 0
    url = urlsplit(url_text)
    if url.scheme:
        out.append(
            Node(
                "network.url.scheme",
                url.scheme,
                (
                    MIXED_CASE_OBF
                    # url.scheme is normalized by urlsplit
                    if url_text[0 : len(url.scheme)] not in (url.scheme, url.scheme.upper())
                    else ""
                ),
                0,
                len(url.scheme),
            )
        )
        offset += len(url.scheme) + 1  # scheme + :
    if url.netloc:
        offset += 2  # authority begins with //
        with contextlib.suppress(ValueError):
            out.extend(shift_nodes(parse_authority(url.netloc), offset))
        offset += len(url.netloc)
    if url.path:
        out.append(
            Node(
                "network.url.path",
                *normalize_path(url.path),
                offset,
                offset := offset + len(url.path),
            )
        )
    if url.query:
        offset += 1  # query starts with ?
        out.append(
            Node(
                "network.url.query",
                unquote_to_bytes(url.query),
                start=offset,
                end=(offset := offset + len(url.query)),
            )
        )
    if url.fragment:
        offset += 1  # fragment starts with #
        out.append(
            Node(
                "network.url.fragment",
                unquote_to_bytes(url.fragment),
                start=offset,
                end=offset + len(url.fragment),
            )
        )
    return out


def parse_authority(authority: bytes) -> list[Node]:
    """Split a URL's authority into it's consituent parts and unquote them"""
    out = []
    offset = 0
    userinfo, address = authority.rsplit(b"@", 1) if b"@" in authority else (b"", authority)
    username, password = userinfo.split(b":", 1) if b":" in userinfo else (userinfo, b"")
    host, _ = address.rsplit(b":", 1) if re.match(rb"(?r):\d*", address) else (address, b"")
    if username:
        out.append(
            Node(
                "network.url.username",
                unquote_to_bytes(username),
                "",
                0,
                len(username),
            )
        )
        offset += len(username)
    if password:
        offset += 1  # for the :
        out.append(
            Node(
                "network.url.password",
                unquote_to_bytes(password),
                "",
                offset,
                offset := offset + len(password),
            )
        )
    if not host:
        return out
    if userinfo:
        offset += 1  # for the @
    host = unquote_to_bytes(host)
    if host.startswith(b"["):
        if not host.endswith(b"]"):
            raise ValueError("Invalid IPv6 URL")
        with contextlib.suppress(ValueError):
            out.append(parse_ipv6(host[1:-1]).shift(offset + 1))
    else:
        try:
            out.append(parse_ip(host).shift(offset))
        except ValueError:
            if is_domain(host):
                out.append(Node("network.domain", host, "", offset, offset + len(host)))
    return out


def normalize_percent_encoding(uri: bytes) -> tuple[bytes, str]:
    """Normalize the percent encoding of a URI

    Un-encodes unreserved characters.
    Sets reserved percent encodings to uppercase.

    Args:
        url: the URI

    Returns:
        A tuple of the normalized URI and the obfuscation
    """

    def normalize_percent(match: re.Match[bytes]) -> bytes:
        """Normalize a single percent encoded byte"""
        byte = binascii.unhexlify(match.group(1))
        if b"A" <= byte <= b"Z" or b"a" <= byte <= b"z" or b"0" <= byte <= b"9" or byte in (b"-", b".", b"_", b"~"):
            return byte
        return match.group(0).upper()

    normalized = re.sub(
        rb"(?i)%([0-9a-f]{2})",
        normalize_percent,
        uri,
    )
    return normalized, "escape.percent" if len(normalized) < len(uri) else ""


def normalize_path(path: bytes) -> tuple[bytes, str]:
    """
    Decodes and normalize a url path.

    Normalized a url path by removing dot segments and decoding percent encodings,
    with the exception of %2F. %2F is not decoded so that the percent encoded path
    can be recovered from the normalized path. If %2F was decoded 'path/path' and
    'path%2Fpath' would be identical after decoding, preventing re-encoding them
    correctly.

    Args:
        path: the url path
    Returns:
        the normalized path,
        the obfuscation label for dot segment removal if there were dot segments
        (defaults to the empty string)

    """
    segments = [
        # Preserve / encoded as %2F to preserve segments
        # since path/path and path%2Fpath are not identical
        # per RFC 3986
        unquote_to_bytes(path_segment).replace(b"/", b"%2F")
        for path_segment in path.split(b"/")
    ]
    # Remove dot segments
    dotless: list[bytes] = []
    for segment in segments:
        if segment == b".":
            pass
        elif segment == b"..":
            if dotless:
                dotless.pop()
        else:
            dotless.append(segment)
    if dotless == [b""]:
        # Maintain starting / if the entire path is dot segments
        return b"/", "url.dotpath"
    return b"/".join(dotless), "url.dotpath" if len(dotless) < len(segments) else ""


def _is_text(b: bytes) -> bool:
    """Checks if a sequence of bytes is ascii plaintext characters"""
    return set(b).issubset(_TEXT_CHARACTERS)


def _fix_whitespace(url: bytes) -> bytes:
    url_replace_mapping = {b"\r": b"", b"\n": b"", b"\t": b"", b" ": b"%20"}

    url = url.strip()
    return re.sub(
        b"|".join(map(re.escape, url_replace_mapping.keys())), lambda m: url_replace_mapping.get(m.group(0), b""), url
    )
