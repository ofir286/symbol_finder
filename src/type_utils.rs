pub fn is_pointer_type<'t>(
    type_finder: &pdb::TypeFinder<'t>,
    type_index: pdb::TypeIndex,
) -> pdb::Result<bool> {
    if type_index == pdb::TypeIndex(0) {
        return Ok(false);
    }
    match type_finder.find(type_index)?.parse()? {
        pdb::TypeData::Pointer(_) => Ok(true),
        pdb::TypeData::Modifier(m) => is_pointer_type(type_finder, m.underlying_type),
        _ => Ok(false),
    }
}

pub fn reconstruct_type_name<'t>(
    type_finder: &pdb::TypeFinder<'t>,
    type_index: pdb::TypeIndex,
    recursion_depth: usize,
) -> pdb::Result<String> {
    if recursion_depth > 10 {
        return Ok("...".to_string());
    }
    if type_index == pdb::TypeIndex(0) {
        return Ok("void".to_string()); // TypeIndex(0) is often "no type" or "void" in some contexts, or "T_NOTYPE"
    }

    match type_finder.find(type_index)?.parse()? {
        pdb::TypeData::Primitive(p) => {
            let name = match p.kind {
                pdb::PrimitiveKind::Void => "void",
                pdb::PrimitiveKind::Char | pdb::PrimitiveKind::RChar => "char",
                pdb::PrimitiveKind::UChar => "unsigned char",
                pdb::PrimitiveKind::WChar => "wchar_t",
                pdb::PrimitiveKind::Short => "short",
                pdb::PrimitiveKind::UShort => "unsigned short",
                pdb::PrimitiveKind::Long | pdb::PrimitiveKind::I32 => "long",
                pdb::PrimitiveKind::ULong | pdb::PrimitiveKind::U32 => "unsigned long",
                pdb::PrimitiveKind::Quad | pdb::PrimitiveKind::I64 => "long long",
                pdb::PrimitiveKind::UQuad | pdb::PrimitiveKind::U64 => "unsigned long long",
                pdb::PrimitiveKind::Bool8 | pdb::PrimitiveKind::Bool32 => "bool",
                kind => {
                    return Ok(format!("{:?}", kind));
                }
            };
            Ok(name.to_string())
        }
        pdb::TypeData::Pointer(p) => {
            let underlying =
                reconstruct_type_name(type_finder, p.underlying_type, recursion_depth + 1)?;
            if p.attributes.is_reference() {
                Ok(format!("{}&", underlying))
            } else {
                Ok(format!("{}*", underlying))
            }
        }
        pdb::TypeData::Modifier(m) => {
            let underlying =
                reconstruct_type_name(type_finder, m.underlying_type, recursion_depth + 1)?;
            if m.constant {
                Ok(format!("const {}", underlying))
            } else if m.volatile {
                Ok(format!("volatile {}", underlying))
            } else {
                Ok(underlying)
            }
        }
        pdb::TypeData::Array(a) => {
            let element = reconstruct_type_name(type_finder, a.element_type, recursion_depth + 1)?;
            // TODO: dimensions
            Ok(format!("{}[]", element))
        }
        pdb::TypeData::Class(c) => Ok(c.name.to_string().into_owned()),
        pdb::TypeData::Union(u) => Ok(u.name.to_string().into_owned()),
        pdb::TypeData::Enumeration(e) => Ok(e.name.to_string().into_owned()),
        pdb::TypeData::Procedure(_) => Ok("function".to_string()),
        _ => Ok("unknown_type".to_string()),
    }
}
