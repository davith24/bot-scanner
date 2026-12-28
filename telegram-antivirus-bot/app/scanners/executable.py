"""Engine E: static executable metadata. Binaries are parsed, never run.

Every finding here is a warning: packed sections or odd headers also occur in
legitimate software, so they must not decide a verdict on their own.
"""

import time
from typing import Any

from app.scanners.base import (
    EngineResult,
    FindingKind,
    LimitCode,
    ScanObject,
    ScanRequest,
)
from app.scanners.coverage import Analyzer, has_analyzer
from app.scanners.isolation import SandboxedScanner

ENGINE_NAME = "executable"
_HIGH_ENTROPY = 7.2
_INJECTION_IMPORTS = frozenset(
    {"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection",
     "QueueUserAPC", "SetThreadContext", "RtlCreateUserThread"}
)  # fmt: skip


def preload_parsers() -> None:
    import pefile  # noqa: F401


def analyze_executables(objects: list[ScanObject], deadline: float) -> EngineResult:
    result = EngineResult(engine=ENGINE_NAME)
    parsers = {"pe": _pe, "elf": _elf, "macho": _macho}
    for obj in objects:
        if time.monotonic() > deadline:
            result.limit(LimitCode.TIME, "executable analysis time limit reached")
            break
        try:
            parsers[obj.identity.format_id](result, obj)
        except Exception as exc:  # parsers raise arbitrary types on malformed input
            result.limit(
                LimitCode.CORRUPT,
                f"{obj.display or obj.identity.label}: {type(exc).__name__} while parsing",
            )
    return result


def _describe(result: EngineResult, obj: ScanObject, **values: object) -> None:
    """Metadata is recorded for the submitted file only, to keep reports readable."""
    if obj.depth == 0:
        result.metadata.update({key: str(value)[:300] for key, value in values.items()})


def _warn(result: EngineResult, obj: ScanObject, name: str, evidence: str) -> None:
    result.add(name, FindingKind.WARNING, evidence, category="executable", object_path=obj.display)


def _clean(raw: bytes) -> str:
    text = raw.rstrip(b"\x00").decode("latin-1")
    return "".join(ch if ch.isprintable() else "?" for ch in text)


def _pe(result: EngineResult, obj: ScanObject) -> None:
    import pefile

    pe = pefile.PE(str(obj.path), fast_load=True)
    try:
        directory = pefile.DIRECTORY_ENTRY
        pe.parse_data_directories(
            directories=[
                directory["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                directory["IMAGE_DIRECTORY_ENTRY_RESOURCE"],
            ]
        )
        security = pe.OPTIONAL_HEADER.DATA_DIRECTORY[directory["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
        signed = security.VirtualAddress != 0 and security.Size != 0
        imports: dict[str, set[str]] = {}
        for library in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
            names = {_clean(item.name) for item in library.imports if item.name}
            imports[_clean(library.dll)] = names
        functions = set().union(*imports.values()) if imports else set()
        resources = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
        _describe(
            result,
            obj,
            format="PE32+" if pe.OPTIONAL_HEADER.Magic == 0x20B else "PE32",
            machine=pefile.MACHINE_TYPE.get(pe.FILE_HEADER.Machine, "unknown"),
            kind="DLL" if pe.is_dll() else "driver" if pe.is_driver() else "EXE",
            sections=", ".join(_clean(s.Name) for s in pe.sections[:20]),
            imported_libraries=", ".join(sorted(imports)[:20]),
            imported_functions=len(functions),
            signature="present (not verified)" if signed else "none",
            resource_types=len(resources.entries) if resources else 0,
        )
        packed = [
            _clean(s.Name)
            for s in pe.sections
            if s.SizeOfRawData > 1024 and s.get_entropy() > _HIGH_ENTROPY
        ]
        if packed:
            _warn(
                result,
                obj,
                "Pe.HighEntropySection",
                f"Compressed or encrypted sections: {', '.join(packed[:5])}",
            )
        writable_code = [
            _clean(s.Name)
            for s in pe.sections
            if s.Characteristics & 0x20000000 and s.Characteristics & 0x80000000
        ]
        if writable_code:
            _warn(
                result,
                obj,
                "Pe.WritableCode",
                f"Sections both writable and executable: {', '.join(writable_code[:5])}",
            )
        entry = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        if entry and not any(s.contains_rva(entry) for s in pe.sections):
            _warn(
                result,
                obj,
                "Pe.EntryPointOutsideSections",
                "The entry point is outside all sections",
            )
        injection = functions & _INJECTION_IMPORTS
        if len(injection) >= 3:
            _warn(
                result,
                obj,
                "Pe.InjectionImports",
                f"Can modify other processes: {', '.join(sorted(injection))}",
            )
    finally:
        pe.close()


def _elf(result: EngineResult, obj: ScanObject) -> None:
    from elftools.elf.dynamic import DynamicSection
    from elftools.elf.elffile import ELFFile

    with obj.path.open("rb") as handle:
        elf = ELFFile(handle)
        needed: list[str] = []
        dynamic: Any
        writable_code = False
        interpreter = ""
        segment: Any
        for segment in elf.iter_segments():
            if segment["p_type"] == "PT_LOAD" and segment["p_flags"] & 1 and segment["p_flags"] & 2:
                writable_code = True
            if segment["p_type"] == "PT_INTERP":
                interpreter = segment.get_interp_name()
        for section in elf.iter_sections():
            if isinstance(section, DynamicSection):
                for dynamic in section.iter_tags("DT_NEEDED"):
                    needed.append(dynamic.needed)
        _describe(
            result,
            obj,
            format=f"ELF{elf.elfclass}",
            machine=elf.get_machine_arch(),
            kind=elf["e_type"],
            sections=elf.num_sections(),
            imported_libraries=", ".join(needed[:20]),
            interpreter=interpreter,
            symbols="present" if elf.get_section_by_name(".symtab") else "stripped",
            signature="not applicable",
        )
        if writable_code:
            _warn(result, obj, "Elf.WritableCode", "A segment is both writable and executable")
        if elf.num_sections() == 0:
            _warn(result, obj, "Elf.NoSectionTable", "The section table was removed")


def _macho(result: EngineResult, obj: ScanObject) -> None:
    from macholib.mach_o import CPU_TYPE_NAMES, LC_CODE_SIGNATURE, MH_FILETYPE_SHORTNAMES
    from macholib.MachO import MachO

    binary: Any = MachO(str(obj.path))
    architectures: list[str] = []
    libraries: set[str] = set()
    signed = False
    kind = ""
    for header in binary.headers:
        cpu = header.header.cputype
        architectures.append(str(CPU_TYPE_NAMES.get(cpu, cpu)))
        kind = MH_FILETYPE_SHORTNAMES.get(header.header.filetype, "unknown")
        signed |= any(command[0].cmd == LC_CODE_SIGNATURE for command in header.commands)
        libraries.update(name for _index, _type, name in header.walkRelocatables())
    _describe(
        result,
        obj,
        format="Mach-O",
        machine=", ".join(architectures),
        kind=kind,
        imported_libraries=", ".join(sorted(libraries)[:20]),
        signature="present (not verified)" if signed else "none",
    )


class ExecutableScanner(SandboxedScanner):
    name = ENGINE_NAME
    task = "executable"

    def select(self, request: ScanRequest) -> list[ScanObject]:
        return [
            obj
            for obj in request.objects
            if has_analyzer(obj.identity.format_id, Analyzer.EXECUTABLE)
        ]
