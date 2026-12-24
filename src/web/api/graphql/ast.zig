//! GraphQL abstract syntax tree nodes and lexer token definitions.
//!
//! Covers the executable portion of the GraphQL specification:
//! queries, mutations, subscriptions, fields, aliases, arguments, directives,
//! variables, inline fragments, named fragments, selection sets, object and
//! list values.
//!
//! All slices in these nodes are owned by the parser's allocator, and all
//! string slices borrow from the original document text. See
//! `parser.Parser.parseDocument` for the ownership contract.

const std = @import("std");
const Allocator = std.mem.Allocator;

/// The lexical category of a token produced by the GraphQL lexer.
pub const TokenKind = enum {
    /// End-of-input token.
    eof,
    /// Identifier name token.
    name,
    /// Integer literal token.
    intValue,
    /// Floating-point literal token.
    floatValue,
    /// String literal token.
    stringValue,
    /// Exclamation mark punctuator.
    punctuatorBang,
    /// Dollar sign punctuator.
    punctuatorDollar,
    /// Ampersand punctuator.
    punctuatorAmp,
    /// Left parenthesis punctuator.
    punctuatorParenL,
    /// Right parenthesis punctuator.
    punctuatorParenR,
    /// Spread operator punctuator.
    punctuatorSpread,
    /// Colon punctuator.
    punctuatorColon,
    /// Equals punctuator.
    punctuatorEquals,
    /// At sign punctuator.
    punctuatorAt,
    /// Left bracket punctuator.
    punctuatorBracketL,
    /// Right bracket punctuator.
    punctuatorBracketR,
    /// Left brace punctuator.
    punctuatorBraceL,
    /// Pipe punctuator.
    punctuatorPipe,
    /// Right brace punctuator.
    punctuatorBraceR,
};

/// A single lexed token.
pub const Token = struct {
    /// Lexical category of the token.
    kind: TokenKind,
    /// Token text as a slice into the source document. For `.stringValue` the
    /// surrounding quotes are excluded and escapes are left unprocessed.
    text: []const u8,
    /// Byte offset of the token's first character in the source document.
    pos: usize,
};

/// A GraphQL input value that may appear in arguments, variable defaults, or
/// list/object literals.
pub const Value = union(enum) {
    /// Variable reference name.
    variable: []const u8,
    /// Integer literal.
    int: i64,
    /// Floating-point literal.
    float: f64,
    /// String literal.
    string: []const u8,
    /// Boolean literal.
    boolean: bool,
    /// Null literal.
    nullVal: void,
    /// Enum value literal.
    enumVal: []const u8,
    /// List of values.
    list: []const Value,
    /// Input object fields.
    object: []const ObjectField,
};

/// One `name: value` entry of an input object literal.
pub const ObjectField = struct {
    /// Field name as written in the document.
    name: []const u8,
    value: Value,
};

/// One `name: value` argument of a field or directive.
pub const Argument = struct {
    /// Argument name as written in the document.
    name: []const u8,
    /// Argument value.
    value: Value,
};

/// A directive application such as `@include(if: $flag)`.
pub const Directive = struct {
    /// Directive name without the leading `@`.
    name: []const u8,
    /// Arguments supplied to the directive; empty when none are written.
    arguments: []const Argument,
};

/// One entry in a selection set.
pub const Selection = union(enum) {
    /// Field selection.
    field: Field,
    /// Fragment spread selection.
    fragmentSpread: FragmentSpread,
    /// Inline fragment selection.
    inlineFragment: InlineFragment,
};

/// A field selection with optional alias, arguments, directives, and sub-selection.
pub const Field = struct {
    /// Response key override written before the colon; `null` when the field is
    /// not aliased.
    alias: ?[]const u8 = null,
    /// The actual field name to resolve.
    name: []const u8,
    /// Field arguments; empty when none are written.
    arguments: []const Argument = &.{},
    /// Directives applied to the field; empty when none are written.
    directives: []const Directive = &.{},
    /// Nested selection set for object fields; empty for leaf fields.
    selectionSet: []const Selection = &.{},
};

/// A named fragment spread (`...UserName`).
pub const FragmentSpread = struct {
    /// Fragment name without the leading `...`.
    name: []const u8,
    /// Directives applied to the spread; empty when none are written.
    directives: []const Directive = &.{},
};

/// An inline fragment, optionally restricted to a concrete type.
pub const InlineFragment = struct {
    /// Type condition after `on`; `null` when the fragment applies to the parent type.
    typeCondition: ?[]const u8 = null,
    /// Directives applied to the fragment; empty when none are written.
    directives: []const Directive = &.{},
    /// The fragment's selection set.
    selectionSet: []const Selection = &.{},
};

/// The operation kind of a GraphQL request.
pub const OperationType = enum {
    /// Query operation keyword.
    query,
    /// Mutation operation keyword.
    mutation,
    /// Subscription operation keyword.
    subscription,
};

/// A single variable declaration in an operation header, e.g. `$limit: Int = 10`.
pub const VariableDefinition = struct {
    /// Variable name without the leading `$`.
    name: []const u8,
    /// Named type of the variable, e.g. `Int` or `UserInput`.
    typeName: []const u8,
    /// Whether the type is non-null (`!`).
    isNonNull: bool = false,
    /// Whether the type is wrapped in a list (`[...]`).
    isList: bool = false,
    /// Default value used when the variable is not supplied; `null` when absent.
    defaultValue: ?Value = null,
};

/// A `query`, `mutation`, or `subscription` definition.
pub const OperationDefinition = struct {
    /// Which operation this definition performs.
    operationType: OperationType,
    /// Operation name; `null` for an anonymous shorthand query.
    name: ?[]const u8 = null,
    /// Declared variables; empty when none are declared.
    variableDefinitions: []const VariableDefinition = &.{},
    /// Directives applied to the operation; empty when none are written.
    directives: []const Directive = &.{},
    /// The operation's root selection set.
    selectionSet: []const Selection = &.{},
};

/// A named fragment definition (`fragment X on Type { ... }`).
pub const FragmentDefinition = struct {
    /// Fragment name referenced by spreads.
    name: []const u8,
    /// The type the fragment applies to.
    typeCondition: []const u8,
    /// Directives applied to the definition; empty when none are written.
    directives: []const Directive = &.{},
    /// The fragment's selection set.
    selectionSet: []const Selection = &.{},
};

/// A top-level document definition.
pub const Definition = union(enum) {
    /// Operation definition.
    operation: OperationDefinition,
    /// Fragment definition.
    fragment: FragmentDefinition,
};

/// A parsed GraphQL document: one or more operations and fragments.
pub const Document = struct {
    /// Top-level definitions in source order; never empty for a successful parse.
    definitions: []const Definition,
};
