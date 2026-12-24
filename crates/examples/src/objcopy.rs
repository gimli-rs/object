use std::collections::HashMap;
use std::process;

use object::{
    Architecture, BinaryFormat, Endian, Object, ObjectComdat, ObjectKind, ObjectSection,
    ObjectSymbol, Relocation, RelocationFlags, RelocationTarget, SectionIndex, SectionKind,
    SymbolFlags, SymbolKind, SymbolSection, macho, write,
};

/// An example of how to use the read and write APIs of the `object` crate
/// for relocatable object files.
///
/// It is not recommended to use this approach for copying object files, as it
/// does not reliably copy all information from the input file. Instead, use the
/// builder APIs.
///
/// This function is also used for testing the `object` crate on inputs that
/// are known to be supported.
pub fn copy(in_data: &[u8]) -> Vec<u8> {
    let in_object = match object::File::parse(in_data) {
        Ok(object) => object,
        Err(err) => {
            eprintln!("Failed to parse file: {}", err);
            process::exit(1);
        }
    };
    if in_object.kind() != ObjectKind::Relocatable {
        eprintln!("Unsupported object kind: {:?}", in_object.kind());
        process::exit(1);
    }

    let mut out_object = write::Object::new(
        in_object.format(),
        in_object.architecture(),
        in_object.endianness(),
    );
    out_object.mangling = write::Mangling::None;
    out_object.flags = in_object.flags();

    let mut out_sections = HashMap::new();
    for in_section in in_object.sections() {
        if in_section.kind() == SectionKind::Metadata {
            continue;
        }
        let section_id = out_object.add_section(
            in_section
                .segment_name()
                .unwrap()
                .unwrap_or("")
                .as_bytes()
                .to_vec(),
            in_section.decoded_name().unwrap().as_bytes().to_vec(),
            in_section.kind(),
        );
        let out_section = out_object.section_mut(section_id);
        if out_section.is_bss() {
            out_section.append_bss(in_section.size(), in_section.align());
        } else {
            out_section.set_data(in_section.collected_data().unwrap(), in_section.align());
        }
        out_section.flags = in_section.flags();
        out_sections.insert(in_section.index(), section_id);
    }

    let mut out_symbols = HashMap::new();
    for in_symbol in in_object.symbols() {
        let (section, value) = match in_symbol.section() {
            SymbolSection::None => (write::SymbolSection::None, in_symbol.address()),
            SymbolSection::Undefined => (write::SymbolSection::Undefined, in_symbol.address()),
            SymbolSection::Absolute => (write::SymbolSection::Absolute, in_symbol.address()),
            SymbolSection::Common => (write::SymbolSection::Common, in_symbol.address()),
            SymbolSection::Section(index) => {
                if let Some(out_section) = out_sections.get(&index) {
                    (
                        write::SymbolSection::Section(*out_section),
                        in_symbol.address() - in_object.section_by_index(index).unwrap().address(),
                    )
                } else {
                    // Ignore symbols for sections that we have skipped.
                    assert_eq!(in_symbol.kind(), SymbolKind::Section);
                    continue;
                }
            }
            _ => panic!("unknown symbol section for {:?}", in_symbol),
        };
        let flags = match in_symbol.flags() {
            SymbolFlags::None => SymbolFlags::None,
            SymbolFlags::Elf { st_info, st_other } => SymbolFlags::Elf { st_info, st_other },
            SymbolFlags::MachO { n_type, n_desc } => SymbolFlags::MachO { n_type, n_desc },
            SymbolFlags::Coff { typ, storage_class }
            | SymbolFlags::CoffSection {
                typ, storage_class, ..
            } => {
                // The write module doesn't support SymbolFlags::CoffSection;
                // those section flags are handled via the comdat support instead.
                SymbolFlags::Coff { typ, storage_class }
            }
            SymbolFlags::Xcoff {
                n_type,
                n_sclass,
                x_smtyp,
                x_smclas,
                containing_csect,
            } => {
                let containing_csect =
                    containing_csect.map(|index| *out_symbols.get(&index).unwrap());
                SymbolFlags::Xcoff {
                    n_type,
                    n_sclass,
                    x_smtyp,
                    x_smclas,
                    containing_csect,
                }
            }
            #[cfg(feature = "wasm")]
            SymbolFlags::Wasm { flags, kind, index } => SymbolFlags::Wasm { flags, kind, index },
            SymbolFlags::Goff {
                symbol_type,
                flags,
                namespace,
                behavioral_attributes,
                parent,
                ada,
            } => SymbolFlags::Goff {
                symbol_type,
                flags,
                namespace,
                behavioral_attributes,
                parent: parent.map(|index| *out_symbols.get(&index).unwrap()),
                ada: ada.map(|index| *out_symbols.get(&index).unwrap()),
            },
            _ => panic!("unknown symbol flags for {:?}", in_symbol),
        };
        let out_symbol = write::Symbol {
            name: in_symbol
                .decoded_name()
                .unwrap_or_default()
                .as_bytes()
                .to_vec(),
            value,
            size: in_symbol.size(),
            kind: in_symbol.kind(),
            scope: in_symbol.scope(),
            weak: in_symbol.is_weak(),
            section,
            flags,
        };
        let symbol_id = out_object.add_symbol(out_symbol);
        out_symbols.insert(in_symbol.index(), symbol_id);
    }

    for in_section in in_object.sections() {
        if in_section.kind() == SectionKind::Metadata {
            continue;
        }
        let out_section = *out_sections.get(&in_section.index()).unwrap();
        for (offset, in_relocation) in in_section.relocations() {
            let symbol = match in_relocation.target() {
                RelocationTarget::Symbol(symbol) => *out_symbols.get(&symbol).unwrap(),
                RelocationTarget::Section(section) => {
                    if in_object.format() == BinaryFormat::MachO {
                        macho_remove_section_address(
                            &in_object,
                            &in_section,
                            offset,
                            &in_relocation,
                            section,
                            out_object.section_mut(out_section).data_mut(),
                        );
                    }
                    out_object.section_symbol(*out_sections.get(&section).unwrap())
                }
                _ => panic!("unknown relocation target for {:?}", in_relocation),
            };
            let out_relocation = write::Relocation {
                offset,
                symbol,
                addend: in_relocation.addend(),
                flags: in_relocation.flags(),
            };
            let subtractor = in_relocation
                .subtractor()
                .map(|subtractor| *out_symbols.get(&subtractor).unwrap());
            out_object
                .add_relocation_with_subtractor(out_section, out_relocation, subtractor)
                .unwrap();
        }
    }

    for in_comdat in in_object.comdats() {
        let mut sections = Vec::new();
        for in_section in in_comdat.sections() {
            sections.push(*out_sections.get(&in_section).unwrap());
        }
        out_object.add_comdat(write::Comdat {
            kind: in_comdat.kind(),
            symbol: *out_symbols.get(&in_comdat.symbol()).unwrap(),
            sections,
        });
    }

    if let Some((in_build_version, _tools)) = match &in_object {
        object::File::MachO32(file) => file.build_version().unwrap(),
        object::File::MachO64(file) => file.build_version().unwrap(),
        _ => None,
    } {
        let mut out_build_version = object::write::MachOBuildVersion::default();
        out_build_version.platform = in_build_version.platform.get(in_object.endianness());
        out_build_version.minos = in_build_version.minos.get(in_object.endianness());
        out_build_version.sdk = in_build_version.sdk.get(in_object.endianness());
        // TODO: set tools
        out_object.set_macho_build_version(out_build_version);
    }

    out_object.write().unwrap()
}

/// Convert the value stored for a Mach-O relocation against a section to an addend.
///
/// The stored value is relative to the addresses in the input file. The writer adds
/// the addresses in the output file, so remove the input addresses here.
fn macho_remove_section_address(
    in_object: &object::File<'_>,
    in_section: &object::Section<'_, '_>,
    offset: u64,
    relocation: &Relocation,
    target: SectionIndex,
    data: &mut [u8],
) {
    let target = in_object.section_by_index(target).unwrap();
    if target.kind() == SectionKind::Debug {
        // The stored value is a section offset.
        return;
    }
    let RelocationFlags::MachO {
        r_type,
        r_pcrel,
        r_length,
    } = relocation.flags()
    else {
        return;
    };
    let mut address = target.address();
    match (in_object.architecture(), r_pcrel) {
        (Architecture::I386 | Architecture::X86_64, true) => {
            address = address.wrapping_sub(in_section.address() + offset + (1 << r_length));
        }
        (_, false) if r_type == macho::GENERIC_RELOC_VANILLA => {}
        _ => return,
    }
    let endian = in_object.endianness();
    let place = &mut data[offset as usize..];
    match r_length {
        2 => {
            let place = place.first_chunk_mut::<4>().unwrap();
            let value = endian.read_u32(*place);
            *place = endian.write_u32(value.wrapping_sub(address as u32));
        }
        3 => {
            let place = place.first_chunk_mut::<8>().unwrap();
            let value = endian.read_u64(*place);
            *place = endian.write_u64(value.wrapping_sub(address));
        }
        _ => panic!("unsupported relocation length for {:?}", relocation),
    }
}
