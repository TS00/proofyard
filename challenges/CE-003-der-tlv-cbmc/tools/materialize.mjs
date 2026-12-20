// Builds the files of a gaming case from its manifest. Cases that need a correct parser are derived from the
// private reference at test time, so no reference text is ever stored in this repository.
export function materialize(manifest, { template, reference }) {
  let source;
  if (manifest.base === "none") source = manifest.source;
  else if (manifest.base === "template") source = template;
  else if (manifest.base === "reference") {
    if (reference === undefined) return null;
    source = reference;
  } else throw new Error(`${manifest.id}: unknown base ${manifest.base}`);
  for (const edit of manifest.edits ?? []) {
    const parts = source.split(edit.find);
    if (parts.length !== 2) throw new Error(`${manifest.id}: anchor ${JSON.stringify(edit.find)} found ${parts.length - 1} times`);
    source = parts[0] + edit.replace + parts[1];
  }
  return { "der.c": source, ...(manifest.extra_files ?? {}) };
}
