// Package-owned offline checks. Only static call metadata is inspected.
const targets = [
  { from: "@absolutejs/key-transparency", name: "createKeyTransparencyClient" },
];
function inspect(input, { absent, unknown }) {
  function transparency(r) {
    r.callback("now", true);
    r.limit("maxEvidenceAgeMs", 0);
    r.object("provider.manifest");
    r.methods("provider", "monitor", "search", "update");
    r.methods("store", "load", "save");
  }
  transparency(input);
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "key-transparency diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspect);
  },
};
