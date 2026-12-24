use object::{Object, ObjectSection, build, macho};

const TEXT: &[u8] = &[0xc3; 16];

/// Build a dylib with `__text` at file offset `0x200`, and an `LC_ID_DYLIB` name of `name_len`.
fn dylib(name_len: usize) -> build::macho::Builder<'static> {
    let mut builder = build::macho::Builder::new(object::Endianness::Little, true);
    builder.header.filetype = macho::MH_DYLIB;

    let section = builder.sections.add();
    section.sectname[..6].copy_from_slice(b"__text");
    section.segname[..6].copy_from_slice(b"__TEXT");
    section.addr = 0x200;
    section.data = build::macho::SectionData::Data(TEXT.into());
    let section_id = section.id();

    let segment = builder.segments.add();
    segment.segname[..6].copy_from_slice(b"__TEXT");
    segment.vmsize = 0x4000;
    segment.sections.push(section_id);
    let segment_id = segment.id();

    builder
        .commands
        .push(build::macho::LoadCommand::Segment(segment_id));
    builder
        .commands
        .push(build::macho::LoadCommand::IdDylib(build::macho::Dylib {
            delete: false,
            cmd: macho::LC_ID_DYLIB,
            name: vec![b'a'; name_len].into(),
            timestamp: 0,
            current_version: Default::default(),
            compatibility_version: Default::default(),
        }));
    builder
}

#[test]
fn test_load_commands_fit_before_first_section() {
    let mut buf = Vec::new();
    dylib(0x100).write(&mut buf).unwrap();

    let file = object::File::parse(&*buf).unwrap();
    let text = file.section_by_name("__text").unwrap();
    assert_eq!(text.data().unwrap(), TEXT);
}

// The load commands must not be allowed to overwrite the section data.
#[test]
fn test_load_commands_overlap_first_section() {
    let mut buf = Vec::new();
    let err = dylib(0x200).write(&mut buf).unwrap_err();
    assert!(
        err.to_string()
            .starts_with("Not enough space for load commands"),
        "{err}"
    );
    assert!(buf.is_empty());
}
