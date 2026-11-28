//! C++ undecoration for hosts without `dbghelp.dll`.
//!
//! `msvc_demangler` parses MSVC decorated names into an AST, but its own text output differs
//! from `UnDecorateSymbolName` in ways that break scoped-name matching
//! (`std::basic_ios<char,struct std::char_traits<char> >` vs `std::basic_ios<char,
//! std::char_traits<char> >`). This module renders the AST with dbghelp's conventions, in two
//! modes (`UNDNAME_NAME_ONLY` and `UNDNAME_COMPLETE`):
//!
//! * name-only drops the `struct` / `class` / `union` keywords (`enum` is always kept); the
//!   complete form keeps all four;
//! * 64-bit pointers and references are followed by ` __ptr64`;
//! * `__int64` / `unsigned __int64` Microsoft integer names;
//! * function types print as `ret __cdecl(args)`, function pointers as `ret (__cdecl*)(args)`;
//! * template argument lists put a space before `>` after a `>` or a trailing `const`, and a
//!   space before `,` after a trailing `const` (not after `* __ptr64 const`).
//!
//! The expectations in the tests were captured from dbghelp itself.

use msvc_demangler::{
    CallingConv, FuncClass, Name, NameSequence, Operator, Params, ParseResult, StorageClass,
    Symbol, Type, VarStorageKind,
};
use std::cell::Cell;

/// `[scope::]name` of a decorated name as dbghelp's `UNDNAME_NAME_ONLY` prints it, or `None`
/// if the name does not parse (callers fall back to the leading identifier, like the Windows
/// path does when dbghelp fails).
pub(crate) fn name_only(decorated: &str) -> Option<String> {
    undecorate(decorated, Mode::NameOnly)
}

/// Full declaration text as dbghelp's `UNDNAME_COMPLETE` prints it, or `None` if the name
/// does not parse or is a kind this renderer does not cover (thunks, dynamic initializers).
pub(crate) fn complete(decorated: &str) -> Option<String> {
    undecorate(decorated, Mode::Complete)
}

fn undecorate(decorated: &str, mode: Mode) -> Option<String> {
    if decorated.starts_with("??_C@") {
        return Some(string_literal_name(decorated, mode == Mode::Complete));
    }
    // The parser can panic on pathological input; report that as "not demangled".
    let rendered = std::panic::catch_unwind(|| render(decorated, mode)).ok()??;
    Some(rendered).filter(|s| !s.is_empty())
}

/// `??_C@_<width><length>@<crc>@<contents>@[<unique>@...]`: a string literal, which the
/// parser rejects. dbghelp prints plain literals as `` `string' ``; literals with a trailing
/// unique-name suffix print as ` ?? ::<suffix>::`string'` (` ?? ?? ::...` when complete).
fn string_literal_name(decorated: &str, complete: bool) -> String {
    const PLAIN: &str = "`string'";
    let Some(rest) = decorated.strip_prefix("??_C@_") else {
        return PLAIN.to_string();
    };
    // One width character, then the length: a single digit, or hex letters ended by `@`.
    let rest = rest.get(1..).unwrap_or_default();
    let rest = match rest.chars().next() {
        Some(c) if c.is_ascii_digit() => rest.get(1..).unwrap_or_default(),
        _ => rest.split_once('@').map_or("", |(_, tail)| tail),
    };
    // `<crc>@<contents>@` never contain a raw `@` inside their fields.
    let mut fields = rest.split('@');
    let suffix: Vec<&str> = fields.by_ref().skip(2).filter(|s| !s.is_empty()).collect();
    if suffix.is_empty() {
        return PLAIN.to_string();
    }
    let scope: Vec<&str> = suffix.into_iter().rev().collect();
    // `UNDNAME_COMPLETE` prints the placeholder for the missing return type twice.
    let placeholder = if complete { " ?? ?? ::" } else { " ?? ::" };
    format!("{placeholder}{}::{PLAIN}", scope.join("::"))
}

fn render(decorated: &str, mode: Mode) -> Option<String> {
    parse_and_render(decorated, mode).or_else(|| {
        // Thunk adjustments are part of the complete text, so only the name may drop them.
        if mode != Mode::NameOnly {
            return None;
        }
        let plain = without_vtordisp_adjustor(decorated)?;
        parse_and_render(&plain, mode)
    })
}

/// The parser rejects virtual-thunk function classes with `this`-adjustment numbers
/// (`$4PPPPPPPM@A@EAA...`). The adjustment is irrelevant to the name, so rewrite the last such
/// class into the matching plain virtual member class (`$0`..`$5` -> `E F M N U V`).
fn without_vtordisp_adjustor(decorated: &str) -> Option<String> {
    // A number is one digit, or `?`-negatable hex letters terminated by `@`.
    fn number_len(s: &str) -> Option<usize> {
        let body = s.strip_prefix('?').unwrap_or(s);
        let skipped = s.len() - body.len();
        match body.as_bytes().first()? {
            b'0'..=b'9' => Some(skipped + 1),
            b'A'..=b'P' => Some(skipped + body.find('@')? + 1),
            _ => None,
        }
    }
    let pos = decorated.rmatch_indices('$').find_map(|(i, _)| {
        let class = match decorated.as_bytes().get(i + 1)? {
            b'0' => 'E',
            b'1' => 'F',
            b'2' => 'M',
            b'3' => 'N',
            b'4' => 'U',
            b'5' => 'V',
            _ => return None,
        };
        let first = number_len(decorated.get(i + 2..)?)?;
        let second = number_len(decorated.get(i + 2 + first..)?)?;
        let end = i + 2 + first + second;
        // What follows is the `this` qualifiers: `E` (64-bit) or `A`..`D` (cv).
        matches!(decorated.as_bytes().get(end)?, b'A'..=b'E').then_some((i, end, class))
    })?;
    let (start, end, class) = pos;
    Some(format!(
        "{}{class}{}",
        &decorated[..start],
        &decorated[end..]
    ))
}

fn parse_and_render(decorated: &str, mode: Mode) -> Option<String> {
    let parsed: ParseResult<'_> = msvc_demangler::parse(decorated).ok()?;
    let first = Ctx::new(false, decorated, mode);
    let text = first.render_parsed(&parsed)?;
    // Pointers of the function signature count as evidence of a 64-bit decoration too.
    let _ = first.type_text(&parsed.symbol_type, "");
    if first.saw_ptr64.get() {
        // The parser loses the 64-bit marker of some pointers; once any pointer of the name
        // is known to be 64-bit, those are 64-bit too.
        return Ctx::new(true, decorated, mode).render_parsed(&parsed);
    }
    Some(text)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// `UNDNAME_NAME_ONLY`: `[scope::]name`; `struct`/`class`/`union` dropped, `enum` kept.
    NameOnly,
    /// `UNDNAME_COMPLETE`: access, return type, calling convention, parameters, qualifiers;
    /// `struct`/`class`/`union`/`enum` kept.
    Complete,
}

struct Ctx {
    mode: Mode,
    /// Restore the 64-bit marker the parser lost on pointers to const/volatile pointers.
    force_ptr64: bool,
    /// The parser drops the 64-bit marker of pointers to arrays, so it is read from the
    /// decoration instead: `E` between the pointer kind and the array type (`AEAY`).
    array_ptr64: bool,
    /// Last three bytes of the decoration (zero padded): a pointer-typed variable ends with
    /// `[E]<cv>`, which the parser does not read.
    tail: [u8; 3],
    /// Set when a pointer carrying the 64-bit marker was rendered.
    saw_ptr64: Cell<bool>,
}

fn bytes(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// Storage class a type carries as a pointee: its own cv-qualifiers, plus `PTR64` when the
/// pointer that points to it is 64-bit.
fn pointee_class(t: &Type<'_>) -> StorageClass {
    match t {
        Type::Ptr(_, sc)
        | Type::Ref(_, sc)
        | Type::RValueRef(_, sc)
        | Type::Array(_, _, sc)
        | Type::Var(_, _, sc)
        | Type::Alias(_, sc)
        | Type::Struct(_, sc)
        | Type::Union(_, sc)
        | Type::Class(_, sc)
        | Type::Enum(_, sc)
        | Type::Void(sc)
        | Type::Bool(sc)
        | Type::Char(sc)
        | Type::Schar(sc)
        | Type::Uchar(sc)
        | Type::Short(sc)
        | Type::Ushort(sc)
        | Type::Int(sc)
        | Type::Uint(sc)
        | Type::Long(sc)
        | Type::Ulong(sc)
        | Type::Int64(sc)
        | Type::Uint64(sc)
        | Type::Int128(sc)
        | Type::Uint128(sc)
        | Type::Wchar(sc)
        | Type::Char8(sc)
        | Type::Char16(sc)
        | Type::Char32(sc)
        | Type::Float(sc)
        | Type::Double(sc)
        | Type::Ldouble(sc) => *sc,
        Type::MemberFunction(_, _, _, sc, _)
        | Type::MemberFunctionPointer(_, _, _, _, sc, _)
        | Type::NonMemberFunction(_, _, sc, _) => *sc,
        _ => StorageClass::empty(),
    }
}

fn qualifiers(sc: StorageClass) -> String {
    let mut s = String::new();
    if sc.contains(StorageClass::CONST) {
        s.push_str(" const");
    }
    if sc.contains(StorageClass::VOLATILE) {
        s.push_str(" volatile");
    }
    if sc.contains(StorageClass::UNALIGNED) {
        s.push_str(" __unaligned");
    }
    s
}

fn calling_conv(cc: CallingConv) -> &'static str {
    match cc {
        CallingConv::Cdecl => "__cdecl",
        CallingConv::Pascal => "__pascal",
        CallingConv::Thiscall => "__thiscall",
        CallingConv::Stdcall => "__stdcall",
        CallingConv::Fastcall => "__fastcall",
        CallingConv::_Regcall => "__regcall",
    }
}

fn guard(label: &str, scope: Option<u32>) -> String {
    match scope {
        Some(n) => format!("{label}{{{n}}}"),
        None => label.to_string(),
    }
}

fn operator_name(op: &Operator<'_>) -> Option<String> {
    let s = match op {
        Operator::Ctor | Operator::Dtor | Operator::Conversion => return None,
        Operator::New => "operator new",
        Operator::Delete => "operator delete",
        Operator::Equal => "operator=",
        Operator::RShift => "operator>>",
        Operator::LShift => "operator<<",
        Operator::Bang => "operator!",
        Operator::EqualEqual => "operator==",
        Operator::BangEqual => "operator!=",
        Operator::Subscript => "operator[]",
        Operator::Arrow => "operator->",
        Operator::Star => "operator*",
        Operator::PlusPlus => "operator++",
        Operator::MinusMinus => "operator--",
        Operator::Minus => "operator-",
        Operator::Plus => "operator+",
        Operator::Amp => "operator&",
        Operator::ArrowStar => "operator->*",
        Operator::Slash => "operator/",
        Operator::Percent => "operator%",
        Operator::Less => "operator<",
        Operator::LessEqual => "operator<=",
        Operator::Greater => "operator>",
        Operator::GreaterEqual => "operator>=",
        Operator::Comma => "operator,",
        Operator::Call => "operator()",
        Operator::Tilde => "operator~",
        Operator::Caret => "operator^",
        Operator::Pipe => "operator|",
        Operator::AmpAmp => "operator&&",
        Operator::PipePipe => "operator||",
        Operator::StarEqual => "operator*=",
        Operator::PlusEqual => "operator+=",
        Operator::MinusEqual => "operator-=",
        Operator::SlashEqual => "operator/=",
        Operator::PercentEqual => "operator%=",
        Operator::GreaterGreaterEqual => "operator>>=",
        Operator::LessLessEqual => "operator<<=",
        Operator::AmpEqual => "operator&=",
        Operator::PipeEqual => "operator|=",
        Operator::CaretEqual => "operator^=",
        Operator::VFTable => "`vftable'",
        Operator::VBTable => "`vbtable'",
        Operator::VCall => "`vcall'",
        Operator::Typeof => "`typeof'",
        Operator::String => "`string'",
        Operator::VBaseDtor => "`vbase destructor'",
        Operator::VectorDeletingDtor => "`vector deleting destructor'",
        Operator::DefaultCtorClosure => "`default constructor closure'",
        Operator::ScalarDeletingDtor => "`scalar deleting destructor'",
        Operator::VectorCtorIterator => "`vector constructor iterator'",
        Operator::VectorDtorIterator => "`vector destructor iterator'",
        Operator::VectorVBaseCtorIterator => "`vector vbase constructor iterator'",
        Operator::VirtualDisplacementMap => "`virtual displacement map'",
        Operator::EHVectorCtorIterator => "`eh vector constructor iterator'",
        Operator::EHVectorDtorIterator => "`eh vector destructor iterator'",
        Operator::EHVectorVBaseCtorIterator => "`eh vector vbase constructor iterator'",
        Operator::CopyCtorClosure => "`copy constructor closure'",
        Operator::LocalVFTable => "`local vftable'",
        Operator::LocalVFTableCtorClosure => "`local vftable constructor closure'",
        Operator::ArrayNew => "operator new[]",
        Operator::ArrayDelete => "operator delete[]",
        Operator::PlacementDeleteClosure => "`placement delete closure'",
        Operator::PlacementArrayDeleteClosure => "`placement delete[] closure'",
        Operator::CoroutineAwait => "operator co_await",
        Operator::LiteralOperatorName => "operator \"\"",
        Operator::RTTIBaseClassArray => "`RTTI Base Class Array'",
        Operator::RTTIClassHierarchyDescriptor => "`RTTI Class Hierarchy Descriptor'",
        Operator::RTTIClassCompleteObjectLocator => "`RTTI Complete Object Locator'",
        Operator::DynamicInitializer => "`dynamic initializer'",
        Operator::DynamicAtexitDtor => "`dynamic atexit destructor'",
        Operator::LocalStaticGuard(scope) => return Some(guard("`local static guard'", *scope)),
        Operator::LocalStaticThreadGuard(scope) => {
            return Some(guard("`local static thread guard'", *scope))
        }
        Operator::RTTIBaseClassDescriptor(a, b, c, d) => {
            return Some(format!("`RTTI Base Class Descriptor at ({a},{b},{c},{d})'"))
        }
        Operator::RTTITypeDescriptor(..) => return None,
    };
    Some(s.to_string())
}

impl Ctx {
    fn new(force_ptr64: bool, decorated: &str, mode: Mode) -> Self {
        let array_ptr64 = decorated
            .as_bytes()
            .windows(3)
            .any(|w| w[0] == b'E' && (b'A'..=b'D').contains(&w[1]) && w[2] == b'Y');
        let mut tail = [0u8; 3];
        let bytes = decorated.as_bytes();
        let keep = bytes.len().min(3);
        tail[3 - keep..].copy_from_slice(&bytes[bytes.len() - keep..]);
        Ctx {
            mode,
            force_ptr64,
            array_ptr64,
            tail,
            saw_ptr64: Cell::new(false),
        }
    }

    /// The cv-qualification of a pointer-typed variable whose trailing storage class carries
    /// the 64-bit marker `E` (`3PEAXEA`), which the parser does not read; `None` without the
    /// marker. The type of a pointer to `unsigned char` itself ends in `E`, so that case needs
    /// one more byte of context.
    fn var_marker(&self, inner: &Type<'_>) -> Option<StorageClass> {
        let mut leaf = inner;
        while let Type::Ptr(p, _) | Type::Ref(p, _) | Type::RValueRef(p, _) = leaf {
            leaf = p;
        }
        let [a, b, c] = self.tail;
        let marker = if matches!(leaf, Type::Uchar(_)) { a } else { b };
        if marker != b'E' {
            return None;
        }
        match c {
            b'A' => Some(StorageClass::empty()),
            b'B' => Some(StorageClass::CONST),
            b'C' => Some(StorageClass::VOLATILE),
            b'D' => Some(StorageClass::CONST | StorageClass::VOLATILE),
            _ => None,
        }
    }

    fn render_parsed(&self, parsed: &ParseResult<'_>) -> Option<String> {
        match self.mode {
            Mode::NameOnly => self.name_only(parsed),
            Mode::Complete => self.complete(parsed),
        }
    }

    fn name_only(&self, parsed: &ParseResult<'_>) -> Option<String> {
        let mut out = self.symbol(&parsed.symbol, Some(&parsed.symbol_type))?;
        if let Type::VCallThunk(offset, _) = parsed.symbol_type {
            out.push_str(&format!("{{{offset}}}'"));
        } else if let Type::ThreadSafeStaticGuard(n) = parsed.symbol_type {
            out.push_str(&format!("::$TSS{n}"));
        }
        Some(out)
    }

    /// Declaration text: `[access: ][static |virtual ]ret conv scope::name(params)[ quals]`.
    fn complete(&self, parsed: &ParseResult<'_>) -> Option<String> {
        // Dynamic initializers, guards and thunk adjustors carry details the AST drops.
        if matches!(
            parsed.symbol.name,
            Name::Operator(
                Operator::DynamicInitializer
                    | Operator::DynamicAtexitDtor
                    | Operator::LocalStaticGuard(_)
                    | Operator::LocalStaticThreadGuard(_)
            )
        ) {
            return None;
        }
        let name = self.symbol(&parsed.symbol, Some(&parsed.symbol_type))?;
        let conversion = matches!(parsed.symbol.name, Name::Operator(Operator::Conversion));
        match &parsed.symbol_type {
            Type::MemberFunction(class, cc, params, sc, ret) => {
                if class.contains(FuncClass::THUNK) {
                    return None;
                }
                self.function_text(*class, *cc, params, *sc, ret, &name, conversion)
            }
            Type::NonMemberFunction(cc, params, sc, ret) => {
                self.function_text(FuncClass::GLOBAL, *cc, params, *sc, ret, &name, conversion)
            }
            Type::Var(inner, kind, sc) => {
                let prefix = match kind {
                    VarStorageKind::PrivateStatic => "private: static ",
                    VarStorageKind::ProtectedStatic => "protected: static ",
                    VarStorageKind::PublicStatic => "public: static ",
                    VarStorageKind::Global | VarStorageKind::FunctionLocalStatic => "",
                };
                // The trailing storage class is the cv-qualification of the declared object
                // (for pointers: of the pointer itself).
                let mut cv = *sc & (StorageClass::CONST | StorageClass::VOLATILE);
                let pointer_var =
                    matches!(**inner, Type::Ptr(..) | Type::Ref(..) | Type::RValueRef(..));
                let mut ptr64 = "";
                if pointer_var {
                    if let Some(tail_cv) = self.var_marker(inner) {
                        cv |= tail_cv;
                    }
                    if sc.contains(StorageClass::PTR64) || self.var_marker(inner).is_some() {
                        self.saw_ptr64.set(true);
                        ptr64 = " __ptr64";
                    }
                }
                let decl = format!("{ptr64} {name}");
                let text = match &**inner {
                    Type::Ptr(p, psc) => self.pointer(p, *psc | cv, "*", &decl)?,
                    Type::Ref(p, psc) => self.pointer(p, *psc | cv, "&", &decl)?,
                    Type::RValueRef(p, psc) => self.pointer(p, *psc | cv, "&&", &decl)?,
                    Type::Array(..) => self.type_text(inner, &decl)?,
                    other => format!("{}{}{decl}", self.type_text(other, "")?, qualifiers(cv)),
                };
                Some(format!("{prefix}{text}"))
            }
            Type::CXXVFTable(names, sc) | Type::CXXVBTable(names, sc) => {
                let constant = if sc.contains(StorageClass::CONST) {
                    "const "
                } else {
                    ""
                };
                let target = if names.names.is_empty() {
                    String::new()
                } else {
                    format!("{{for `{}'}}", self.scope(names)?)
                };
                Some(format!("{constant}{name}{target}"))
            }
            Type::VCallThunk(offset, cc) => Some(format!(
                "[thunk]: {} {name}{{{offset},{{flat}}}}' }}'",
                calling_conv(*cc)
            )),
            _ => self.name_only(parsed),
        }
    }

    /// `[access: ][static ][virtual ]ret conv name(params)[quals]`; `ret` is omitted for
    /// constructors, destructors and conversion operators.
    #[allow(clippy::too_many_arguments)]
    fn function_text(
        &self,
        class: FuncClass,
        cc: CallingConv,
        params: &Params<'_>,
        sc: StorageClass,
        ret: &Type<'_>,
        name: &str,
        conversion: bool,
    ) -> Option<String> {
        if sc.contains(StorageClass::PTR64) {
            self.saw_ptr64.set(true);
        }
        let mut out = String::new();
        for (flag, text) in [
            (FuncClass::PRIVATE, "private: "),
            (FuncClass::PROTECTED, "protected: "),
            (FuncClass::PUBLIC, "public: "),
            (FuncClass::STATIC, "static "),
            (FuncClass::VIRTUAL, "virtual "),
        ] {
            if class.contains(flag) {
                out.push_str(text);
            }
        }
        let mut tail = format!("{name}({})", self.function_params(params)?);
        // `)const`: dbghelp puts no space between the parameter list and `const`.
        tail.push_str(qualifiers(sc).trim_start());
        if sc.contains(StorageClass::PTR64) {
            tail.push_str(" __ptr64");
        }
        let declarator = format!("{} {tail}", calling_conv(cc));
        // A function returning a function pointer wraps its own declarator:
        // `void (__cdecl*__cdecl f(int))(void)`.
        if let (false, Type::Ptr(pointee, _)) = (conversion, ret) {
            if let Type::NonMemberFunction(ptr_cc, ..) = &**pointee {
                let wrapped = format!("({}*{declarator})", calling_conv(*ptr_cc));
                out.push_str(&self.type_text(pointee, &wrapped)?);
                return Some(out);
            }
        }
        let ret = if conversion {
            String::new()
        } else {
            self.type_text(ret, "")?
        };
        if !ret.is_empty() {
            out.push_str(&ret);
            out.push(' ');
        }
        out.push_str(&declarator);
        Some(out)
    }

    fn symbol(&self, sym: &Symbol<'_>, ty: Option<&Type<'_>>) -> Option<String> {
        let scope = self.scope(&sym.scope)?;
        let name = self.final_name(sym, ty)?;
        Some(if scope.is_empty() {
            name
        } else {
            format!("{scope}::{name}")
        })
    }

    /// Scope names are stored innermost first; print outermost first.
    fn scope(&self, seq: &NameSequence<'_>) -> Option<String> {
        let mut parts = Vec::with_capacity(seq.names.len());
        for name in seq.names.iter().rev() {
            parts.push(self.one_name(name)?);
        }
        Some(parts.join("::"))
    }

    fn one_name(&self, name: &Name<'_>) -> Option<String> {
        Some(match name {
            Name::Md5(b) => format!("??@{}@", bytes(b)),
            Name::Operator(op) => operator_name(op)?,
            Name::NonTemplate(b) => bytes(b),
            Name::AsInterface(b) => format!("[{}]", bytes(b)),
            Name::Template(inner, params) => {
                format!("{}{}", self.one_name(inner)?, self.template_args(params)?)
            }
            Name::Discriminator(n) => format!("`{n}'"),
            Name::ParsedName(res) => {
                if self.mode == Mode::NameOnly {
                    // The enclosing function's signature is not printed, but its pointers
                    // still tell whether the decoration is 64-bit.
                    let _ = self.type_text(&res.symbol_type, "");
                }
                format!("`{}'", self.render_parsed(res)?)
            }
            Name::AnonymousNamespace(_) => "`anonymous namespace'".to_string(),
        })
    }

    /// The last component of a symbol. Constructors and destructors print the name of the
    /// enclosing class (`scope.names[0]`, template arguments included).
    fn final_name(&self, sym: &Symbol<'_>, ty: Option<&Type<'_>>) -> Option<String> {
        let enclosing = || sym.scope.names.first();
        Some(match &sym.name {
            Name::Operator(Operator::Ctor) => self.one_name(enclosing()?)?,
            Name::Operator(Operator::Dtor) => format!("~{}", self.one_name(enclosing()?)?),
            Name::Template(inner, params) if matches!(**inner, Name::Operator(Operator::Ctor)) => {
                format!(
                    "{}{}",
                    self.one_name(enclosing()?)?,
                    self.template_args(params)?
                )
            }
            Name::Template(inner, params) if matches!(**inner, Name::Operator(Operator::Dtor)) => {
                format!(
                    "~{}{}",
                    self.one_name(enclosing()?)?,
                    self.template_args(params)?
                )
            }
            Name::Operator(Operator::Conversion) => match ty {
                Some(Type::MemberFunction(_, _, _, _, ret)) => {
                    format!("operator {}", self.type_text(ret, "")?)
                }
                _ => "operatorcast".to_string(),
            },
            Name::Operator(Operator::RTTITypeDescriptor(_, rtti)) => {
                format!("{} `RTTI Type Descriptor'", self.type_text(rtti, "")?)
            }
            other => self.one_name(other)?,
        })
    }

    /// `<arg,arg>` with dbghelp's spacing before `,` and `>`.
    fn template_args(&self, params: &Params<'_>) -> Option<String> {
        let mut parts = Vec::with_capacity(params.types.len());
        for ty in &params.types {
            parts.push(self.type_text(ty, "")?);
        }
        // Empty parameter packs print as nothing; only trailing ones lose their comma.
        while parts.last().is_some_and(|p| p.is_empty()) {
            parts.pop();
        }
        let mut out = String::from("<");
        for (i, part) in parts.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(part);
            // dbghelp separates a trailing `const` from the following `,` / `>`, except
            // after a pointer.
            let after_pointer = part.ends_with("__ptr64 const")
                || part.ends_with("* const")
                || part.ends_with("& const");
            if (part.ends_with(" const") || part.ends_with(" volatile")) && !after_pointer {
                out.push(' ');
            }
        }
        if out.ends_with('>') {
            out.push(' ');
        }
        out.push('>');
        Some(out)
    }

    fn function_params(&self, params: &Params<'_>) -> Option<String> {
        let mut parts = Vec::with_capacity(params.types.len());
        for ty in params
            .types
            .iter()
            .filter(|t| **t != Type::EmptyParameterPack)
        {
            parts.push(self.type_text(ty, "")?);
        }
        Some(parts.join(","))
    }

    /// `struct` / `class` / `union` are printed by `UNDNAME_COMPLETE` only; `enum` always is.
    fn keyword(&self, word: &'static str) -> &'static str {
        if self.mode == Mode::Complete {
            word
        } else {
            ""
        }
    }

    fn named(
        &self,
        sym: &Symbol<'_>,
        sc: StorageClass,
        keyword: &str,
        decl: &str,
    ) -> Option<String> {
        let name = self.symbol(sym, None)?;
        let head = if keyword.is_empty() {
            name
        } else {
            format!("{keyword} {name}")
        };
        Some(format!("{head}{}{decl}", qualifiers(sc)))
    }

    /// Renders type `t` around declarator text `decl` (what sits between the type and its
    /// suffix: empty, ` * __ptr64`, `(__cdecl*)`, ...).
    fn type_text(&self, t: &Type<'_>, decl: &str) -> Option<String> {
        let builtin =
            |text: &str, sc: &StorageClass| Some(format!("{text}{}{decl}", qualifiers(*sc)));
        match t {
            Type::None | Type::EmptyParameterPack | Type::RTTIType | Type::ConstantString(_) => {
                Some(String::new())
            }
            Type::Ptr(inner, sc) => self.pointer(inner, *sc, "*", decl),
            Type::Ref(inner, sc) => self.pointer(inner, *sc, "&", decl),
            Type::RValueRef(inner, sc) => self.pointer(inner, *sc, "&&", decl),
            Type::Array(len, inner, sc) => {
                let mut text = self.type_text(inner, "")?;
                if !matches!(**inner, Type::Array(..)) {
                    // The parser stores the element's cv-qualifiers on the array node.
                    text.push_str(&qualifiers(*sc));
                }
                let decl = decl.trim_start();
                Some(if !decl.is_empty() {
                    format!("{text} {decl}[{len}]")
                } else if matches!(**inner, Type::Array(..)) {
                    format!("{text}[{len}]")
                } else {
                    format!("{text} [{len}]")
                })
            }
            Type::Var(inner, _, sc) => Some(format!(
                "{}{}",
                self.type_text(inner, decl)?,
                qualifiers(*sc)
            )),
            Type::NonMemberFunction(cc, params, _, ret) => {
                let decl = decl.trim_start();
                let middle = if decl.is_empty() {
                    calling_conv(*cc).to_string()
                } else {
                    decl.to_string()
                };
                Some(format!(
                    "{} {middle}({})",
                    self.type_text(ret, "")?,
                    self.function_params(params)?
                ))
            }
            Type::MemberFunction(_, cc, params, sc, ret) => {
                if sc.contains(StorageClass::PTR64) {
                    self.saw_ptr64.set(true);
                }
                let decl = decl.trim_start();
                let middle = if decl.is_empty() {
                    calling_conv(*cc).to_string()
                } else {
                    decl.to_string()
                };
                let mut text = format!(
                    "{} {middle}({})",
                    self.type_text(ret, "")?,
                    self.function_params(params)?
                );
                text.push_str(qualifiers(*sc).trim_start());
                Some(text)
            }
            Type::MemberFunctionPointer(class, func_class, cc, params, sc, ret) => {
                if !func_class.is_empty() {
                    // `$1?f@@...`: the address of a function used as a template argument.
                    let name = self.symbol(class, None)?;
                    if self.mode == Mode::Complete {
                        let text =
                            self.function_text(*func_class, *cc, params, *sc, ret, &name, false)?;
                        return Some(format!("&{text}"));
                    }
                    return Some(format!("&{name}"));
                }
                let mut text = format!(
                    "{} ({} {}::*)({})",
                    self.type_text(ret, "")?,
                    calling_conv(*cc),
                    self.symbol(class, None)?,
                    self.function_params(params)?
                );
                text.push_str(qualifiers(*sc).trim_start());
                if sc.contains(StorageClass::PTR64) {
                    self.saw_ptr64.set(true);
                    text.push_str(" __ptr64");
                }
                Some(text)
            }
            Type::Constant(n) => Some(n.to_string()),
            Type::TemplateParameterWithIndex(n) => Some(format!("`template-parameter{n}'")),
            Type::ThreadSafeStaticGuard(n) => Some(format!("TSS{n}")),
            Type::Alias(sym, sc) => self.named(sym, *sc, "", decl),
            Type::Struct(sym, sc) => self.named(sym, *sc, self.keyword("struct"), decl),
            Type::Class(sym, sc) => self.named(sym, *sc, self.keyword("class"), decl),
            Type::Union(sym, sc) => self.named(sym, *sc, self.keyword("union"), decl),
            Type::Enum(sym, sc) => self.named(sym, *sc, "enum", decl),
            Type::Void(sc) => builtin("void", sc),
            Type::Bool(sc) => builtin("bool", sc),
            Type::Char(sc) => builtin("char", sc),
            Type::Schar(sc) => builtin("signed char", sc),
            Type::Uchar(sc) => builtin("unsigned char", sc),
            Type::Short(sc) => builtin("short", sc),
            Type::Ushort(sc) => builtin("unsigned short", sc),
            Type::Int(sc) => builtin("int", sc),
            Type::Uint(sc) => builtin("unsigned int", sc),
            Type::Long(sc) => builtin("long", sc),
            Type::Ulong(sc) => builtin("unsigned long", sc),
            Type::Int64(sc) => builtin("__int64", sc),
            Type::Uint64(sc) => builtin("unsigned __int64", sc),
            Type::Int128(sc) => builtin("__int128", sc),
            Type::Uint128(sc) => builtin("unsigned __int128", sc),
            Type::Wchar(sc) => builtin("wchar_t", sc),
            Type::Char8(sc) => builtin("char8_t", sc),
            Type::Char16(sc) => builtin("char16_t", sc),
            Type::Char32(sc) => builtin("char32_t", sc),
            Type::Float(sc) => builtin("float", sc),
            Type::Double(sc) => builtin("double", sc),
            Type::Ldouble(sc) => builtin("long double", sc),
            Type::VarArgs => Some("...".to_string()),
            Type::Nullptr => Some("std::nullptr_t".to_string()),
            Type::CXXVBTable(..) | Type::CXXVFTable(..) | Type::VCallThunk(..) => {
                Some(String::new())
            }
        }
    }

    /// Pointer/reference to `inner`. Function and array pointees need the declarator wrapped in
    /// parentheses (`void (__cdecl*)(int)`, `char (& __ptr64)[4]`).
    fn pointer(
        &self,
        inner: &Type<'_>,
        sc: StorageClass,
        sigil: &str,
        decl: &str,
    ) -> Option<String> {
        if let Type::NonMemberFunction(cc, ..) | Type::MemberFunction(_, cc, ..) = inner {
            // Function pointers carry no `__ptr64`.
            let decl = format!("({}{sigil}{}{decl})", calling_conv(*cc), qualifiers(sc));
            return self.type_text(inner, &decl);
        }
        // `Q`/`R`/`S` pointers (const/volatile pointers) are built by the parser without the
        // 64-bit marker of the pointer that points to them; on a 64-bit decoration that
        // pointer is 64-bit.
        let lost = self.force_ptr64
            && matches!(inner, Type::Ptr(..) | Type::Ref(..) | Type::RValueRef(..))
            && !pointee_class(inner).contains(StorageClass::PTR64);
        let marked = pointee_class(inner).contains(StorageClass::PTR64)
            || (self.array_ptr64 && matches!(inner, Type::Array(..)));
        if marked {
            self.saw_ptr64.set(true);
        }
        let mut mid = String::from(sigil);
        if marked || lost {
            mid.push_str(" __ptr64");
        }
        mid.push_str(&qualifiers(sc));
        if matches!(inner, Type::Array(..)) {
            self.type_text(inner, &format!("({mid}{decl})"))
        } else {
            self.type_text(inner, &format!(" {mid}{decl}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(decorated: &str) -> String {
        name_only(decorated).unwrap_or_else(|| "<none>".into())
    }

    #[test]
    fn scoped_and_plain_names() {
        assert_eq!(n("?Foo@Bar@@YAXH@Z"), "Bar::Foo");
        assert_eq!(n("?gData@@3HA"), "gData");
    }

    #[test]
    fn vtordisp_thunks_parse_after_dropping_the_adjustment() {
        let thunk = "??_E?$basic_ostream@DU?$char_traits@D@std@@@std@@$4PPPPPPPM@A@EAAPEAXI@Z";
        assert!(
            msvc_demangler::parse(thunk).is_err(),
            "parser limitation this works around"
        );
        assert_eq!(
            n(thunk),
            "std::basic_ostream<char,std::char_traits<char> >::`vector deleting destructor'"
        );
        // Template constants share the `$0` spelling; a name the parser accepts is left alone.
        assert_eq!(without_vtordisp_adjustor("?f@@YAXH@Z"), None);
    }

    #[test]
    fn string_literals_have_no_parseable_name() {
        assert_eq!(n("??_C@_02JDPG@rb@"), "`string'");
        assert_eq!(n("??_C@_00CNPNBAHC@@NNGAKEGL@"), " ?? ::NNGAKEGL::`string'");
        // Letter-encoded length (`BC@`) instead of a single digit.
        assert_eq!(
            n("??_C@_0BC@KBECMAKL@1?43?46?41?45?45?47?43?48@LBKOJDO@"),
            " ?? ::LBKOJDO::`string'"
        );
        assert_eq!(complete("??_C@_02JDPG@rb@").as_deref(), Some("`string'"));
    }

    #[test]
    fn unparseable_names_are_not_demangled() {
        // `invalid backreference: 2` inside a lambda's enclosing function: the parser rejects
        // it, so there is no name (callers fall back to the leading identifier).
        let name = "??$_Reallocate_grow_by@V<lambda_1>@?1??insert@?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QEAAAEAV34@_K0D@Z@_K_KD@?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@AEAAAEAV01@_KV<lambda_1>@?1??insert@01@QEAAAEAV01@00D@Z@_K2D@Z";
        assert_eq!(name_only(name), None);
        assert_eq!(complete(name), None);
    }

    #[test]
    fn thunks_are_left_to_the_fallback() {
        // The adjustor is not part of the parsed name, so `complete` declines.
        assert_eq!(complete("??_ECAboveLockViewManager@@GEA@EAAPEAXI@Z"), None);
        assert_eq!(
            n("??_ECAboveLockViewManager@@GEA@EAAPEAXI@Z"),
            "CAboveLockViewManager::`vector deleting destructor'"
        );
    }
}
