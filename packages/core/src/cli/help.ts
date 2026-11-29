export interface CommandDoc {
  readonly name: string;
  readonly usage: string;
  readonly examples: readonly string[];
  readonly requiresGit: boolean;
  readonly core: boolean;
}

export const CORE_COMMANDS: readonly CommandDoc[] = [
  {
    name: "scan",
    usage: "vstack scan [dir] [--json | --md] [--strict] [--ratchet <file>] [--update-ratchet] [--config <file>] [--allow-missing-rungs]  (exits 1 on uncovered rungs or failing gates)",
    examples: ["vstack scan .", "vstack scan . --allow-missing-rungs", "vstack scan . --strict", "vstack scan . --json > vstack-report.json"],
    requiresGit: false,
    core: true,
  },
  {
    name: "verify",
    usage: "vstack verify [dir] [--strict] [--base <ref>] [--json | --md]",
    examples: ["vstack verify . --strict", "vstack init . && vstack verify . --strict"],
    requiresGit: false,
    core: true,
  },
  {
    name: "run-rung",
    usage: "vstack run-rung [R0..R8|all] [dir] [--json]",
    examples: ["vstack run-rung R2", "vstack run-rung all . --json"],
    requiresGit: false,
    core: true,
  },
  {
    name: "plugins",
    usage: "vstack plugins [list] [--plugin <path>] [--disable-plugin <id>] [--json]",
    examples: ["vstack plugins", "vstack plugins --json", "vstack plugins --plugin ./my-plugin.ts"],
    requiresGit: false,
    core: true,
  },
];

export function formatTopHelp(commands: readonly CommandDoc[]): string {
  const lines = [
    "vstack — Deterministic Verification Stack (Tight-Core + Dogfooded Plugins)",
    "",
    "Usage: vstack <command> [dir] [flags]       vstack <command> --help   vstack help <command>",
    "",
    "Global plugin flags:",
    "  --plugin <path|pkg>        Load an external Veristack plugin package or file",
    "  --disable-plugin <id|*>    Disable a non-guarded plugin (guarded control-plane plugins remain active)",
    "",
    "Core Commands:",
  ];
  for (const c of commands.filter((d) => d.core)) lines.push(`  ${c.usage}`);
  lines.push("  vstack --version | -V", "", "Plugin Commands:");
  for (const c of commands.filter((d) => !d.core)) lines.push(`  ${c.usage}`);
  lines.push(
    "",
    "Examples:",
    "  vstack scan .                                  # first look: ladder, findings, and fixes",
    "  vstack scan . --allow-missing-rungs            # hygiene gates only, ignore missing CI rungs",
    "  vstack no-comments . --fail                    # one gate; exit 1 on findings",
    "  vstack diff-cheats . --base origin/main --fail # guard dropped in this branch?",
    "  vstack init . && vstack verify . --strict      # full receipt-verified ladder",
    "",
    "Exit codes: 0 = pass | 1 = findings or failing gate | 2 = usage error (bad command, flag, value, or path).",
    "Run 'vstack <command> --help' for that command's flags and examples.",
  );
  return lines.join("\n");
}

export function formatCommandHelp(doc: CommandDoc): string {
  const examples = doc.examples.length > 0 ? doc.examples : [`vstack ${doc.name}`];
  const lines = [`Usage: ${doc.usage}`, "", "Examples:", ...examples.map((e) => `  ${e}`)];
  if (doc.requiresGit) lines.push("", "Requires a git repository with at least one commit.");
  lines.push("", "Exit codes: 0 = pass | 1 = findings or failing gate | 2 = usage error.", "Run 'vstack --help' to list every command.");
  return lines.join("\n");
}
