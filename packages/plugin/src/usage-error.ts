import fs from "node:fs";

export class UsageError extends Error {
  readonly hint: string | undefined;
  readonly exitCode = 2;

  constructor(message: string, hint?: string) {
    super(message);
    this.name = "UsageError";
    this.hint = hint;
  }
}

export function isUsageError(err: unknown): err is UsageError {
  return err instanceof UsageError || (err instanceof Error && err.name === "UsageError");
}

function decodeText(buf: Buffer): string {
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) return buf.subarray(2).toString("utf16le");
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    const swapped = Buffer.from(buf.subarray(2));
    swapped.swap16();
    return swapped.toString("utf16le");
  }
  const text = buf.toString("utf8");
  return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}

function locateJsonError(text: string, message: string): string {
  const pos = /position (\d+)/i.exec(message);
  if (!pos) return "";
  const offset = Number(pos[1]);
  const before = text.slice(0, offset);
  const line = before.split("\n").length;
  const col = offset - before.lastIndexOf("\n");
  return ` at line ${line}, column ${col}`;
}

export function readJsonInput(filePath: string, label = "JSON file"): unknown {
  let stat: fs.Stats;
  try {
    stat = fs.statSync(filePath);
  } catch {
    throw new UsageError(`${label} not found: ${filePath}`, "Check the path; relative paths resolve from the current directory.");
  }
  if (stat.isDirectory()) throw new UsageError(`${label} is a directory, not a file: ${filePath}`, "Pass the path to a .json file.");
  const text = decodeText(fs.readFileSync(filePath));
  if (text.trim() === "") throw new UsageError(`${label} is empty: ${filePath}`, "Write a JSON document into the file, then re-run.");
  try {
    return JSON.parse(text);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new UsageError(
      `Invalid JSON in ${filePath}${locateJsonError(text, msg)}: ${msg}`,
      "Fix the JSON syntax (no trailing commas, no comments, double-quoted keys), then re-run.",
    );
  }
}
