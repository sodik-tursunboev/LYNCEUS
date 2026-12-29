"""Hard caps for the message scanner. Every one is tested; hitting one is reported, never fatal."""

MAX_PARTS = 500  # MIME parts walked, containers included
MAX_DEPTH = 20  # MIME nesting
MAX_HEADERS = 1000
MAX_HEADER_CHARS = 8192  # a header value is cut here before any parsing
MAX_ADDRS = 20
MAX_LINKS = 500
MAX_OPEN_LINKS = 20  # links open inside one another; the oldest is closed
MAX_LINK_URL = 8193  # one over the host's URL cap, so the host reports it as too long
MAX_LINK_TEXT = 300
MAX_LINK_BYTES = 1024 * 1024  # all link URLs together
MAX_PART_BYTES = 20 * 1024 * 1024  # one decoded part
MAX_DECODED_TOTAL = 64 * 1024 * 1024  # all decoded parts together
MAX_HTML_CHARS = 2 * 1024 * 1024
MAX_TAGS = 50_000  # in one HTML part
MAX_TAG_WORK = 300_000  # in all parts together (a tag with many attributes or styles counts more)
MAX_HTML_DEPTH = 200
MAX_EXCERPT = 20_000  # visible text handed to the host for keyword checks
MAX_FILENAME = 255
MAX_CHARSET = 60  # characters of a charset name reported
MAX_SUBJECT = 256
MAX_DEFECTS = 20

# Attachments (op "inspect"): each file is opened in its own sandbox process.
MAX_ENTRIES = 2000  # archive entries examined; the rest are counted as a limit hit
MAX_ARCHIVE_DEPTH = 3  # archives inside archives that are opened
MAX_SNIFF = 4096  # bytes read from an archive entry to learn its type
MAX_NESTED_BYTES = 8 * 1024 * 1024  # one nested archive, held in memory
MAX_ARCHIVE_BUDGET = 48 * 1024 * 1024  # all bytes decompressed for one attachment
MAX_NAME_CHARS = 1024  # characters looked at, from its end, of an archive entry's file name
MAX_STREAMS = 1000  # compressed streams behind one another in one .gz, .bz2 or .xz
MAX_REPAIRS = 20  # damaged streams per archive that are read bit by bit up to the damage
MAX_UNPACK_MEMORY = 128 * 1024 * 1024  # what one stream may ask for (xz -9 asks for 64 MB)
MAX_PACKAGE_PART = 2 * 1024 * 1024  # one XML part of an Office file read for its structure
MAX_PACKAGE_BYTES = 8 * 1024 * 1024  # all such parts of one file
MAX_XML_TAGS = 200_000  # elements read in one part
MAX_EXTS = 40  # distinct file extensions reported for an archive
MAX_PIXELS = 16_000_000  # larger images are reported, not decoded
MAX_QR = 20
MAX_QR_CHARS = 2048
MAX_PDF_OBJECTS = 100_000
MAX_PDF_URIS = 100
MAX_URI_CHARS = 2048
MAX_SCRIPT_CHARS = 200_000  # script text examined for smuggling indicators

# Deep content analysis (what a file or an archive member does inside; see contentscan.py)
MAX_CONTENT_BYTES = 1024 * 1024  # one file's bytes examined
MAX_CONTENT_CHARS = 400_000  # ... and its text
MAX_MEMBER_BYTES = 512 * 1024  # one archive member read in full (to hash it and look inside)
MAX_MEMBERS = 64  # archive members hashed and examined per archive
MAX_MEMBER_TOTAL = 3 * 1024 * 1024  # all member bytes examined for one archive
MAX_LAYERS = 4  # encoded layers unwrapped (base64 inside base64 inside ...)
# all bytes produced by decoding, for one file (not MAX_DECODED_TOTAL above, which is the whole
# message: the two shared a name once and the smaller one silently capped every message)
MAX_SCAN_DECODED_TOTAL = 4 * 1024 * 1024
MAX_BLOBS = 16  # encoded blocks tried per layer
# The macro evaluator (vbaeval.py): runs only a macro's own text-building code, with no I/O
MAX_EVAL_STEPS = 400_000  # statements and expression nodes evaluated, all entry points together
MAX_EVAL_SECONDS = 3.0  # wall clock for the whole evaluation
MAX_EVAL_STRING = 256 * 1024  # one value; a longer one is cut (and reported)
MAX_EVAL_STRINGS = 400  # recovered strings kept for searching
MAX_EVAL_ARRAY = 200_000  # elements of one array
MAX_EVAL_HELD = 32 * 1024 * 1024  # characters in all variables together
MAX_EVAL_DEPTH = 24  # nested calls
MAX_EVAL_ROOTS = 40  # entry points run (every procedure nobody calls, plus the auto-run ones)
MAX_CONTENT_URLS = 50
MAX_OLE_STREAMS = 4000  # directory entries read from an OLE compound file
MAX_VBA_CHARS = 300_000  # macro source examined of one module, and of all together as one program
MAX_VBA_TOTAL = 1_200_000  # macro source of all modules searched one by one
MAX_VBA_MODULES = 200
