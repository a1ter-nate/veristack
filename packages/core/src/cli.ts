import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { isUsageError, registerCoreServices, UsageError, type PluginOperation } from "@veristack/plugin";
import { CORE_COMMANDS, formatCommandHelp, formatTopHelp, type CommandDoc } from "./cli/help.ts";
import { parseUsage, VALUE_FLAGS } from "./cli/spec.ts";
import { didYouMean } from "./cli/suggest.ts";
import { normalizeArgv, validateInvocation } from "./cli/validate.ts";
import { getDefaultHostSync } from "./ladder.ts";
import { createPluginHost, type VeristackHostInstance } from "./plugin/host.ts";
import { buildRungStatuses } from "./rungs/coverage.ts";
import { loadRungManifest } from "./rungs/manifest.ts";
import { handleScanCli, handleVerifyAndRunRungCli } from "./rungs/scan-cli.ts";

function resolvePackageVersion(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  for (const rel of ["../package.json", "../../package.json", "../../../package.json"]) {
    const candidate = path.resolve(here, rel);
    if (!fs.existsSync(candidate)) continue;
    try {
      const doc = JSON.parse(fs.readFileSync(candidate, "utf8")) as { name?: string; version?: string };
      if (doc.name === "veristack" && typeof doc.version === "string") return doc.version;
    } catch { continue; }
  }
  return "0.1.27";
}

function flagTokens(args: readonly string[]): string[] {
  const flags: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const tok = args[i] ?? "";
    if (tok === "--") break;
    if (!tok.startsWith("-") || tok === "-") continue;
    flags.push(tok);
  }
  return flags;
}

function extractPluginOperations(args: readonly string[]): { operations: PluginOperation[]; cleanArgs: string[] } {
  const operations: PluginOperation[] = [];
  const cleanArgs: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const tok = args[i] ?? "";
    if (tok === "--plugin" && args[i + 1] && !(args[i + 1] ?? "").startsWith("--")) {
      operations.push({ type: "add", target: args[i + 1] ?? "" });
      i += 1;
      continue;
    }
    if (tok.startsWith("--plugin=")) {
      operations.push({ type: "add", target: tok.slice("--plugin=".length) });
      continue;
    }
    if (tok === "--disable-plugin" && args[i + 1] && !(args[i + 1] ?? "").startsWith("--")) {
      operations.push({ type: "remove", target: args[i + 1] ?? "" });
      i += 1;
      continue;
    }
    if (tok.startsWith("--disable-plugin=")) {
      operations.push({ type: "remove", target: tok.slice("--disable-plugin=".length) });
      continue;
    }
    cleanArgs.push(tok);
  }
  return { operations, cleanArgs };
}

function firstPositional(args: readonly string[]): string {
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] ?? "";
    if (VALUE_FLAGS.has(arg)) { i += 1; continue; }
    if (!arg.startsWith("-")) return arg;
  }
  return ".";
}

function commandDocs(host: VeristackHostInstance): CommandDoc[] {
  const plugin = host.registries.commands().map((c): CommandDoc => ({
    name: c.name,
    usage: c.usage ?? `vstack ${c.name}`,
    examples: c.examples ?? [],
    requiresGit: c.requiresGit === true,
    core: false,
  }));
  return [...CORE_COMMANDS, ...plugin];
}

function handlePluginsCommand(host: VeristackHostInstance, asJson: boolean): number {
  const entries = host.list();
  if (asJson) {
    console.log(JSON.stringify({ count: entries.length, plugins: entries }, null, 2));
    return 0;
  }
  console.log(`Veristack Plugins (${entries.length}):`);
  for (const p of entries) {
    const guardTag = p.guarded ? " [guarded]" : "";
    const errTag = p.error ? ` — ${p.error}` : "";
    console.log(`  - ${p.id} (${p.status}${guardTag}) [${typeof p.source === "string" ? p.source : p.source.type}]${errTag}`);
  }
  return 0;
}

function formatUsageError(cmd: string | undefined, err: UsageError, doc: CommandDoc | undefined): string {
  const prefixed = cmd !== undefined && err.message.startsWith(`vstack ${cmd}`);
  const lines = [prefixed ? err.message : `vstack${cmd ? ` ${cmd}` : ""}: ${err.message}`];
  lines.push(`Hint: ${err.hint ?? (doc?.examples[0] ? `try '${doc.examples[0]}'` : "run 'vstack --help' to list commands and examples.")}`);
  if (doc) lines.push(`Usage: ${doc.usage}`, `Run 'vstack ${doc.name} --help' for examples.`);
  return lines.join("\n");
}

function asFsUsageError(err: unknown): UsageError | null {
  if (!(err instanceof Error)) return null;
  const e = err as Error & { code?: string; path?: string };
  if (!e.code || !["ENOENT", "ENOTDIR", "EISDIR", "EACCES", "EPERM"].includes(e.code)) return null;
  const where = e.path ? `'${e.path}'` : "a path";
  const reason = e.code === "ENOENT" ? "does not exist" : e.code === "EISDIR" ? "is a directory, not a file" : e.code === "ENOTDIR" ? "is not a directory" : "is not readable (permission denied)";
  return new UsageError(`Cannot open ${where}: it ${reason}.`, `Check the path and permissions; relative paths resolve from ${process.cwd()}.`);
}

function checkPluginOperations(host: VeristackHostInstance, operations: readonly PluginOperation[]): void {
  const entries = host.list();
  const ids = new Set(entries.map((p) => p.id));
  const failedByKey = new Map<string, string>();
  for (const p of entries) {
    if (p.status !== "failed") continue;
    const reason = (p.error ?? "unknown error").split(/\r?\n/)[0] ?? "unknown error";
    failedByKey.set(p.id, reason);
    if (typeof p.source === "string") failedByKey.set(p.source, reason);
  }
  const addsExternal = operations.some((op) => op.type === "add");
  for (const op of operations) {
    const failure = op.type === "add" ? failedByKey.get(op.target) : undefined;
    if (failure !== undefined) {
      throw new UsageError(`Could not load plugin '${op.target}': ${failure}`, "Pass a plugin file path (e.g. --plugin ./my-plugin.ts) or an installed package name; 'vstack plugins --plugin <path>' shows load status.");
    }
    if (op.type === "remove" && op.target !== "*" && !addsExternal && !ids.has(op.target)) {
      throw new UsageError(`Unknown plugin id for --disable-plugin: '${op.target}'.${didYouMean(op.target, ids)}`, "Run 'vstack plugins' to list plugin ids, or pass --disable-plugin '*'.");
    }
  }
}

function helpTarget(cmd: string, rest: readonly string[]): { top: boolean; name?: string } | null {
  if (cmd === "help") return rest[0] && !rest[0].startsWith("-") ? { top: false, name: rest[0] } : { top: true };
  const flags = flagTokens(rest);
  return flags.includes("--help") || flags.includes("-h") ? { top: false, name: cmd } : null;
}

interface CommandRequest {
  readonly cmd: string;
  readonly rest: string[];
  readonly operations: readonly PluginOperation[];
  readonly docs: readonly CommandDoc[];
}

async function resolveCommand(host: VeristackHostInstance, req: CommandRequest): Promise<number | { name: string; args: string[] }> {
  const { cmd, rest, operations, docs } = req;
  const help = helpTarget(cmd, rest);
  if (help?.top) {
    console.log(formatTopHelp(docs));
    return 0;
  }
  const name = help?.name ?? cmd;
  const doc = docs.find((d) => d.name === name);
  if (!doc) {
    const names = [...docs.map((d) => d.name), "help", "--help", "--version"];
    const verb = name.startsWith("-") ? "option" : "command";
    throw new UsageError(`Unknown ${verb} '${name}'.${didYouMean(name, names)}`, "Run 'vstack --help' to list commands, or 'vstack scan .' to start.");
  }
  if (help) {
    console.log(formatCommandHelp(doc));
    return 0;
  }
  checkPluginOperations(host, operations);
  const example = doc.examples[0] ?? `vstack ${doc.name}`;
  const args = validateInvocation(parseUsage(doc.name, doc.usage), rest, { cmd: doc.name, cwd: process.cwd(), requiresGit: doc.requiresGit, example });
  return { name: doc.name, args };
}

export async function runCli(argv: readonly string[]): Promise<number> {
  let normalized: string[];
  try {
    normalized = normalizeArgv(argv);
  } catch (err) {
    if (!isUsageError(err)) throw err;
    console.error(formatUsageError(undefined, err, undefined));
    return 2;
  }
  const { operations, cleanArgs } = extractPluginOperations(normalized);
  const cmd = cleanArgs[0];
  const rest = cleanArgs.slice(1);

  if (rest.includes("--strict") && operations.some((op) => op.type === "remove")) {
    console.error("vstack --strict forbids --disable-plugin.\nHint: drop --disable-plugin, or drop --strict for a local exploratory run.");
    return 2;
  }

  const host =
    operations.length === 0
      ? getDefaultHostSync()
      : await createPluginHost({ repoDir: firstPositional(rest), includeBuiltins: true, operations });

  registerCoreServices({
    discoverRepo: (p) => host.discover(p),
    scanRepo: (p, opts) => host.scanSync(p, opts as Record<string, unknown> | undefined),
    buildRungStatuses,
    loadRungManifest: (root) => loadRungManifest(root),
  });

  try {
    const docs = commandDocs(host);
    if (cmd === "--version" || cmd === "-V") {
      console.log(`veristack ${resolvePackageVersion()}`);
      return 0;
    }
    if (!cmd || cmd === "-h" || cmd === "--help") {
      console.log(formatTopHelp(docs));
      return 0;
    }
    const resolved = await resolveCommand(host, { cmd, rest, operations, docs });
    if (typeof resolved === "number") return resolved;
    const { name, args } = resolved;
    const target = name === "run-rung" ? firstPositional(args.slice(1)) : firstPositional(args);
    const asJson = args.includes("--json");
    const asMd = args.includes("--md");
    if (name === "plugins") return handlePluginsCommand(host, asJson);
    if (name === "scan") return await handleScanCli(host, args, target, { asJson, asMd });
    const verifyCode = await handleVerifyAndRunRungCli(host, name, args, target);
    if (verifyCode !== null) return verifyCode;
    const pluginCmd = host.registries.commands().find((c) => c.name === name);
    if (typeof pluginCmd?.run === "function") {
      return await pluginCmd.run({ cmd: name, rest: args, target, asJson, asMd, host });
    }
    throw new UsageError(`Command '${name}' is listed but has no runner.`, `Reinstall veristack or drop the plugin that registers '${name}'. Known: ${docs.map((d) => d.name).join(", ")}`);
  } catch (err) {
    const usage = isUsageError(err) ? err : asFsUsageError(err);
    if (!usage) throw err;
    const doc = commandDocs(host).find((d) => d.name === cmd);
    console.error(formatUsageError(doc ? cmd : undefined, usage, doc));
    return 2;
  } finally {
    if (operations.length > 0) await host.dispose();
  }
}
