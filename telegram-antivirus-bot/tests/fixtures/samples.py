"""Benign sample files, generated in memory. No malware is stored or downloaded.

The EICAR test string is assembled at run time so that this repository does not
trigger antivirus software on developer machines.
"""

import gzip
import io
import struct
import tarfile
import zipfile

import docx
import openpyxl
import pyzipper


def eicar() -> bytes:
    parts = ("X5O!P%@AP[4\\PZX54(P^)7CC)7}$", "EICAR-STANDARD-", "ANTIVIRUS-TEST-FILE!", "$H+H*")
    return "".join(parts).encode()


def zip_of(files: dict[str, bytes | str], *, stored: bool = False) -> bytes:
    buffer = io.BytesIO()
    method = zipfile.ZIP_STORED if stored else zipfile.ZIP_DEFLATED
    with zipfile.ZipFile(buffer, "w", method) as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def nested_zip(levels: int, content: bytes = b"innermost") -> bytes:
    data = zip_of({"leaf.txt": content})
    for level in range(1, levels):
        data = zip_of({f"level{level}.zip": data})
    return data


def encrypted_zip(files: dict[str, bytes], *, aes: bool = True) -> bytes:
    buffer = io.BytesIO()
    encryption = pyzipper.WZ_AES if aes else None
    with pyzipper.AESZipFile(
        buffer, "w", compression=pyzipper.ZIP_DEFLATED, encryption=encryption
    ) as archive:
        archive.setpassword(b"secret")
        for name, content in files.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def mixed_zip() -> bytes:
    """One readable and one encrypted entry."""
    buffer = io.BytesIO()
    with pyzipper.AESZipFile(buffer, "w") as archive:
        archive.writestr("open.txt", b"readable")
        archive.setpassword(b"secret")
        archive.setencryption(pyzipper.WZ_AES)
        archive.writestr("locked.txt", b"hidden")
    return buffer.getvalue()


def tar_of(files: dict[str, bytes], links: dict[str, str] | None = None, mode: str = "w") -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode=mode) as archive:  # type: ignore[call-overload]
        for name, content in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
        for name, target in (links or {}).items():
            info = tarfile.TarInfo(name)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            archive.addfile(info)
    return buffer.getvalue()


def gz_of(content: bytes) -> bytes:
    return gzip.compress(content)


def word_document(text: str = "Hello") -> bytes:
    buffer = io.BytesIO()
    document = docx.Document()
    document.add_paragraph(text)
    document.save(buffer)
    return buffer.getvalue()


def excel_workbook() -> bytes:
    buffer = io.BytesIO()
    workbook = openpyxl.Workbook()
    workbook.active["A1"] = 42
    workbook.save(buffer)
    return buffer.getvalue()


def _replace_in_zip(data: bytes, name: str, transform) -> bytes:  # type: ignore[no-untyped-def]
    output = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(data)) as source, zipfile.ZipFile(output, "w") as target:
        for item in source.namelist():
            content = source.read(item)
            target.writestr(item, transform(content) if item == name else content)
    return output.getvalue()


def word_with_relation(kind: str, target: str) -> bytes:
    relation = (
        '<Relationship Id="rId99" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
        f'relationships/{kind}" Target="{target}" TargetMode="External"/></Relationships>'
    ).encode()
    return _replace_in_zip(
        word_document(),
        "word/_rels/document.xml.rels",
        lambda content: content.replace(b"</Relationships>", relation),
    )


def word_with_dde() -> bytes:
    field = (
        b'<w:p><w:r><w:instrText xml:space="preserve"> DDEAUTO excel "sheet" </w:instrText>'
        b"</w:r></w:p></w:body>"
    )
    return _replace_in_zip(
        word_document(), "word/document.xml", lambda c: c.replace(b"</w:body>", field)
    )


def pdf(extra_objects: list[bytes] | None = None, catalog_extra: bytes = b"") -> bytes:
    """Small valid PDF with a correct cross-reference table."""
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R " + catalog_extra + b" >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>",
        *(extra_objects or []),
    ]
    output = io.BytesIO()
    output.write(b"%PDF-1.7\n")
    offsets = []
    for number, body in enumerate(objects, start=1):
        offsets.append(output.tell())
        output.write(b"%d 0 obj\n%s\nendobj\n" % (number, body))
    start = output.tell()
    output.write(b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1))
    for offset in offsets:
        output.write(b"%010d 00000 n \n" % offset)
    output.write(
        b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objects) + 1, start)
    )
    return output.getvalue()


def pdf_with_auto_javascript() -> bytes:
    return pdf([b"<< /S /JavaScript /JS (app.alert\\('hi'\\)) >>"], b"/OpenAction 4 0 R")


def png() -> bytes:
    import zlib

    def chunk(kind: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(kind + data)
        return struct.pack("!I", len(data)) + kind + data + struct.pack("!I", crc)

    header = struct.pack("!IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    body = zlib.compress(b"\x00\xff\x00\x00")
    return (
        b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", body) + chunk(b"IEND", b"")
    )


def unknown_binary() -> bytes:
    return bytes((i * 197 + i * i * 31) % 251 + 1 for i in range(5000))


def minimal_pe(section_flags: int = 0x60000020) -> bytes:
    """Headers of a 64-bit program whose only code is a ``ret`` instruction."""
    dos = b"MZ" + bytes(58) + struct.pack("<I", 64)
    coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 240, 0x22)
    optional = struct.pack(
        "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        0x20B, 14, 0, 512, 0, 0, 0x1000, 0x1000, 0x140000000, 0x1000, 0x200,
        6, 0, 0, 0, 6, 0, 0, 0x2000, 0x200, 0, 3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
    ) + bytes(128)  # fmt: skip
    section = struct.pack(
        "<8sIIIIIIHHI", b".text", 1, 0x1000, 512, 0x200, 0, 0, 0, 0, section_flags
    )
    headers = dos + b"PE\0\0" + coff + optional + section
    return headers.ljust(0x200, b"\0") + b"\xc3".ljust(512, b"\0")


def minimal_elf(segment_flags: int = 5) -> bytes:
    """ELF header with one loadable segment and no sections."""
    header = b"\x7fELF\x02\x01\x01" + bytes(9)
    header += struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0x400078, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    segment = struct.pack("<IIQQQQQQ", 1, segment_flags, 0, 0x400000, 0x400000, 121, 121, 0x1000)
    return header + segment + b"\xc3"


def svg_with_script() -> bytes:
    return b'<svg xmlns="http://www.w3.org/2000/svg"><script>void 0</script></svg>'


def rtf_with_equation() -> bytes:
    """RTF with an empty OLE object of class Equation.3."""
    name = b"Equation.3\0"
    payload = b"\x00" * 16
    ole = struct.pack("<II", 0x501, 2) + struct.pack("<I", len(name)) + name
    ole += struct.pack("<II", 0, 0) + struct.pack("<I", len(payload)) + payload
    return b"{\\rtf1{\\object\\objemb{\\*\\objdata " + ole.hex().encode() + b"}}}"


def ole_file(streams: dict[str, bytes]) -> bytes:
    """Compound file with root-level streams, enough for olefile and oletools."""
    free, end, fat_mark = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD
    # Streams under 4096 bytes would need the mini stream, so pad all of them.
    padded = {name: data.ljust(4096, b"\0") for name, data in sorted(streams.items())}
    entries_per_sector, body, fat = 4, b"", [fat_mark]
    directory_sectors = (len(padded) + 1 + entries_per_sector - 1) // entries_per_sector
    fat += [*range(2, directory_sectors + 1), end]
    starts = []
    for data in padded.values():
        count = (len(data) + 511) // 512
        starts.append(len(fat))
        fat += [*range(len(fat) + 1, len(fat) + count), end]
        body += data.ljust(count * 512, b"\0")
    assert len(fat) <= 128, "one FAT sector is enough for tests"

    def entry(name: str, kind: int, right: int, child: int, start: int, size: int) -> bytes:
        raw = (name + "\0").encode("utf-16-le")
        return (
            raw.ljust(64, b"\0")
            + struct.pack("<HBBIII", len(raw), kind, 1, free, right, child)
            + bytes(36)
            + struct.pack("<IQ", start, size)
        )

    directory = entry("Root Entry", 5, free, 1, end, 0)
    for index, (name, data) in enumerate(padded.items(), start=1):
        right = index + 1 if index < len(padded) else free
        directory += entry(name, 2, right, free, starts[index - 1], len(data))
    header = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(16)
    header += struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6) + bytes(6)
    header += struct.pack("<IIIIIIIII", 0, 1, 1, 0, 4096, end, 0, end, 0)
    header += struct.pack("<I", 0) + b"\xff" * (4 * 108)
    table = struct.pack(f"<{len(fat)}I", *fat).ljust(512, b"\xff")
    return header + table + directory.ljust(directory_sectors * 512, b"\0") + body


def vba_stream(code: str) -> bytes:
    """VBA source in the MS-OVBA container, stored as literals only."""
    source = b'Attribute VB_Name = "Module1"\r\n' + code.encode()
    # Zero padding after the container would make it unreadable, see ole_file().
    source += b"' filler\r\n" * (4200 // 10)
    output = b"\x01"
    for start in range(0, len(source), 3000):
        part = source[start : start + 3000]
        chunk = b"".join(b"\0" + part[i : i + 8] for i in range(0, len(part), 8))
        output += struct.pack("<H", 0xB000 | (len(chunk) - 1)) + chunk
    return output


# Never runs, and would do nothing if it did: the keywords are in a comment.
HARMLESS_AUTO_MACRO = "Sub AutoOpen()\r\n' Shell and CreateObject are only mentioned\r\nEnd Sub\r\n"
PLAIN_MACRO = "Sub Total()\r\nx = 1 + 1\r\nEnd Sub\r\n"


def word_97(macro: str | None = None, damaged_macro: bool = False) -> bytes:
    streams = {"WordDocument": b"\xec\xa5\xc1\x00"}
    if macro is not None:
        streams["Module1"] = vba_stream(macro)
    if damaged_macro:
        streams["Module2"] = vba_stream(PLAIN_MACRO)[:200]  # rest becomes zeros
    return ole_file(streams)


def word_with_macro(macro: str) -> bytes:
    """A .docm: a normal document plus a VBA project part."""
    output = io.BytesIO(word_document())
    with zipfile.ZipFile(output, "a") as archive:
        archive.writestr("word/vbaProject.bin", ole_file({"Module1": vba_stream(macro)}))
    return output.getvalue()


def ole_package(filename: str) -> bytes:
    """Stream of a file embedded through "Insert > Object"."""
    name = filename.encode() + b"\0"
    data = struct.pack("<H", 2) + name + name + struct.pack("<II", 0x30000, len(name)) + name
    data += struct.pack("<I", 4) + b"data"
    return struct.pack("<I", len(data)) + data


def open_document(extra: dict[str, bytes | str] | None = None) -> bytes:
    kind = "application/vnd.oasis.opendocument.text"
    files: dict[str, bytes | str] = {
        "mimetype": kind,
        "content.xml": "<office:document-content/>",
        "META-INF/manifest.xml": "<manifest:manifest/>",
    }
    return zip_of(files | (extra or {}), stored=True)


def minimal_macho() -> bytes:
    """64-bit header with one library reference and no code."""
    library = b"/usr/lib/libSystem.B.dylib\0".ljust(32, b"\0")
    command = struct.pack("<IIIIII", 0xC, 24 + len(library), 24, 0, 0x10000, 0x10000) + library
    return struct.pack("<IIIIIIII", 0xFEEDFACF, 0x1000007, 3, 2, 1, len(command), 0, 0) + command


def excel_97(macro_sheet: bool = False, auto_open: bool = False, hidden: bool = False) -> bytes:
    def record(kind: int, body: bytes) -> bytes:
        return struct.pack("<HH", kind, len(body)) + body

    sheet = bytes(4) + bytes([hidden, macro_sheet]) + b"\x02\0S1"
    book = record(0x809, struct.pack("<HHHHII", 0x600, 5, 0, 0, 0, 0)) + record(0x85, sheet)
    if auto_open:
        book += record(0x18, struct.pack("<HBBHHHI", 0x20, 0, 1, 0, 0, 0, 0) + b"\0\x01")
    return ole_file({"Workbook": book + record(0x0A, b"")})


def excel_with_macro_sheet(auto_open: bool) -> bytes:
    output = io.BytesIO(excel_workbook())
    if auto_open:
        name = b"<definedNames><definedName name='_xlnm.Auto_Open'/></definedNames></workbook>"
        output = io.BytesIO(
            _replace_in_zip(
                output.getvalue(), "xl/workbook.xml", lambda c: c.replace(b"</workbook>", name)
            )
        )
    with zipfile.ZipFile(output, "a") as archive:
        archive.writestr("xl/macrosheets/sheet1.xml", "<macrosheet/>")
    return output.getvalue()
