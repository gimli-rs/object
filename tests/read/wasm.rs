#![cfg(all(feature = "wasm", feature = "std"))]

use object::read::wasm::WasmFile;
use object::read::{
    ExportFlags, Object, ObjectSection, ObjectSymbol, RelocationTarget, SectionIndex, SymbolKind,
};
use object::wasm;
use std::path::PathBuf;

fn read_testfile(name: &str) -> Vec<u8> {
    let path: PathBuf = ["testfiles", "wasm", name].iter().collect();
    std::fs::read(&path).unwrap_or_else(|err| panic!("{}: {}", path.display(), err))
}

#[test]
fn wasm_relocations_raw() {
    let data = read_testfile("reloc.o");
    let file = WasmFile::parse(&*data).unwrap();

    let code = file.wasm_section_by_id(wasm::SEC_CODE).unwrap();
    let code_relocs = code.wasm_relocations();
    assert_eq!(code_relocs.len(), code.relocations().count());

    // `R_WASM_TYPE_INDEX_LEB` keeps the raw type index instead of a section target.
    let type_reloc = code_relocs
        .iter()
        .find(|r| r.r_type == wasm::R_WASM_TYPE_INDEX_LEB)
        .unwrap();
    assert_eq!(
        *type_reloc,
        wasm::Relocation {
            r_type: wasm::R_WASM_TYPE_INDEX_LEB,
            r_offset: 0x3b,
            r_index: 0,
            r_addend: 0,
        }
    );
    let (_, generic) = code
        .relocations()
        .find(|(offset, _)| *offset == 0x3b)
        .unwrap();
    assert_eq!(
        generic.target(),
        RelocationTarget::Section(file.wasm_section_by_id(wasm::SEC_TYPE).unwrap().index())
    );

    // Data section relocations are relative to the data section payload.
    let data_section = file.wasm_section_by_id(wasm::SEC_DATA).unwrap();
    let data_relocs = data_section.wasm_relocations();
    assert_eq!(
        data_relocs
            .iter()
            .map(|r| (r.r_type, r.r_offset, r.r_index, r.r_addend))
            .collect::<Vec<_>>(),
        [
            (wasm::R_WASM_MEMORY_ADDR_I32, 0x25, 5, 0),
            (wasm::R_WASM_MEMORY_ADDR_I32, 0x2e, 5, 4),
            (wasm::R_WASM_TABLE_INDEX_I32, 0x37, 2, 0),
        ]
    );

    let mut segment_reloc_count = 0;
    for section in file.sections() {
        if section.wasm_index().is_some() {
            continue;
        }
        assert!(section.wasm_relocations().is_empty());
        segment_reloc_count += section.relocations().count();
    }
    assert_eq!(segment_reloc_count, data_relocs.len());

    // Custom section relocations.
    let debug_info = file.section_by_name(".debug_info").unwrap();
    let debug_info_relocs = debug_info.wasm_relocations();
    assert!(!debug_info_relocs.is_empty());
    assert!(
        debug_info_relocs
            .iter()
            .all(|r| u64::from(r.r_offset) < debug_info.size())
    );

    // Sections without a `reloc.*` section have no relocations.
    let type_section = file.wasm_section_by_id(wasm::SEC_TYPE).unwrap();
    assert!(type_section.wasm_relocations().is_empty());
    assert!(
        file.wasm_section_by_index(SectionIndex(0))
            .unwrap()
            .wasm_relocations()
            .is_empty()
    );
}

#[test]
fn wasm_imports_exports() {
    // The imports of relocatable objects are only returned by the low level API.
    let data = read_testfile("reloc.o");
    let file = WasmFile::parse(&*data).unwrap();
    assert_eq!(file.imports().unwrap().count(), 0);
    assert_eq!(
        file.wasm_imports()
            .iter()
            .map(|import| (import.module, import.name, import.kind, import.index))
            .collect::<Vec<_>>(),
        [
            ("env", "__linear_memory", wasm::EXTERNAL_MEMORY, 0),
            ("env", "__stack_pointer", wasm::EXTERNAL_GLOBAL, 0),
            ("env", "_Z13external_funcv", wasm::EXTERNAL_FUNCTION, 0),
            ("env", "__indirect_function_table", wasm::EXTERNAL_TABLE, 0),
            ("env", "__tls_base", wasm::EXTERNAL_GLOBAL, 1),
            ("env", "__cpp_exception", wasm::EXTERNAL_TAG, 0),
            ("env", "__cxa_begin_catch", wasm::EXTERNAL_FUNCTION, 1),
            ("env", "__cxa_end_catch", wasm::EXTERNAL_FUNCTION, 2),
        ]
    );
    assert!(file.wasm_exports().is_empty());

    let data = read_testfile("base.wasm");
    let file = WasmFile::parse(&*data).unwrap();
    assert_eq!(file.wasm_imports().len(), file.imports().unwrap().count());
    assert_eq!(
        file.wasm_exports(),
        [
            wasm::Export {
                name: "memory",
                kind: wasm::EXTERNAL_MEMORY,
                index: 0,
            },
            wasm::Export {
                name: "_start",
                kind: wasm::EXTERNAL_FUNCTION,
                index: 6,
            },
        ]
    );
    for (raw, export) in file.wasm_exports().iter().zip(file.exports().unwrap()) {
        let export = export.unwrap();
        assert_eq!(export.name().name(), Some(raw.name.as_bytes()));
        let ExportFlags::Wasm { kind, index, .. } = export.flags() else {
            panic!("unexpected export flags");
        };
        assert_eq!((kind, index), (raw.kind, raw.index));
    }
}

#[test]
fn wasm_exports_relocatable() {
    #[rustfmt::skip]
    let data = [
        0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00,
        // Type section: `() -> ()`.
        0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
        // Function section.
        0x03, 0x02, 0x01, 0x00,
        // Export section: function 0 as `f`.
        0x07, 0x05, 0x01, 0x01, b'f', 0x00, 0x00,
        // Code section.
        0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b,
        // `linking` section without subsections.
        0x00, 0x09, 0x07, b'l', b'i', b'n', b'k', b'i', b'n', b'g', 0x02,
    ];
    let file = WasmFile::parse(&data[..]).unwrap();
    assert_eq!(file.exports().unwrap().count(), 0);
    assert_eq!(
        file.wasm_exports(),
        [wasm::Export {
            name: "f",
            kind: wasm::EXTERNAL_FUNCTION,
            index: 0,
        }]
    );
    assert_eq!(file.wasm_function_ranges(), [(2, 2)]);
}

#[test]
fn wasm_function_ranges() {
    let data = read_testfile("reloc.o");
    let file = WasmFile::parse(&*data).unwrap();

    let ranges = file.wasm_function_ranges();
    assert_eq!(ranges, [(3, 197), (201, 3), (205, 16)]);

    let code = file.wasm_section_by_id(wasm::SEC_CODE).unwrap();
    let code_data = code.data().unwrap();
    for &(address, size) in ranges {
        // Each body ends with an `end` instruction.
        assert_eq!(code_data[(address + size) as usize - 1], 0x0b);
    }

    let mut function_count = 0;
    for symbol in file.symbols() {
        if symbol.kind() == SymbolKind::Text && symbol.section_index() == Some(code.index()) {
            assert!(ranges.contains(&(symbol.address(), symbol.size())));
            function_count += 1;
        }
    }
    assert_eq!(function_count, ranges.len());
}

#[test]
fn wasm_memory_index() {
    let data = read_testfile("reloc.o");
    let file = WasmFile::parse(&*data).unwrap();
    let mut segment_count = 0;
    for section in file.sections() {
        if section.wasm_index().is_some() {
            assert_eq!(section.wasm_memory_index(), None);
        } else {
            assert_eq!(section.wasm_memory_index(), Some(0));
            segment_count += 1;
        }
    }
    assert_eq!(segment_count, 6);

    // Passive data segments.
    let data = read_testfile("dylink-shared-memory.wasm");
    let file = WasmFile::parse(&*data).unwrap();
    let mut segment_count = 0;
    for section in file.sections() {
        assert_eq!(section.wasm_memory_index(), None);
        if section.wasm_index().is_none() {
            segment_count += 1;
        }
    }
    assert_eq!(segment_count, 3);
}
