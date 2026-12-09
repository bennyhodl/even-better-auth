// A zod schema's structure as JSON, for the Rust open-api generator.
//
// Rust validates a JavaScript endpoint's input by calling back into zod, so
// it never sees the schema. To document the endpoint it needs the schema's
// shape: this walks zod's def and copies what upstream's generator reads,
// under zod's own names. What an OpenAPI schema follows from it is decided
// in Rust (`plugins/open_api/generator.rs`).

/** The def keys that hold one child schema. */
const CHILDREN = ["innerType", "left", "right", "element", "keyType", "valueType", "in", "out"] as const;

/**
 * `schema` as a schema doc, `undefined` when it is not a zod schema.
 *
 * It never reads `def.defaultValue`: zod exposes that as a getter that runs
 * the default's factory, and documenting an endpoint must not run it.
 */
export function schemaDoc(schema: any): unknown {
	const def = schema?._zod?.def;
	if (!def) return undefined;
	const length = (n: unknown) => (typeof n === "number" ? n : undefined);
	const doc: Record<string, unknown> = {
		type: def.type,
		format: def.format,
		description: schema.description,
		optin: schema._zod.optin,
		minLength: length(schema.minLength),
		maxLength: length(schema.maxLength),
		inclusive: def.inclusive,
	};
	for (const key of CHILDREN) doc[key] = schemaDoc(def[key]);
	// Pairs, not an object: the order of the shape is the order of `required`.
	if (def.type === "object") doc.shape = Object.entries(def.shape ?? {}).map(([k, s]) => [k, schemaDoc(s)]);
	if (def.type === "union") doc.options = def.options.map(schemaDoc);
	if (def.type === "literal") doc.values = [...schema.values];
	if (def.type === "enum") doc.values = schema.options;
	return doc;
}
