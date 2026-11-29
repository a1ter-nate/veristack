import assert from "node:assert/strict";
import test from "node:test";
import { lintNoComments } from "@veristack/plugin-anti-slop";

test("C# doc comment above an attribute sharing a line with public is allowed", () => {
  const src = [
    "namespace Fixture;",
    "public static class Widgets",
    "{",
    "    /// <summary>Builds a widget.</summary>",
    "    [Pure] public static int Build() => 1;",
    "",
    "    /// <summary>Stacked attributes on their own lines.</summary>",
    "    [Pure]",
    "    [Obsolete(\"use Build\")]",
    "    public static int Old() => 0;",
    "}",
  ].join("\n");
  assert.deepEqual(lintNoComments("src/Widgets.cs", src, "csharp").map((h) => h.line), []);
});

test("Rust doc comment above an inline attribute and pub item is allowed", () => {
  const src = [
    "/// Builds a widget.",
    "#[inline] pub fn build() -> i32 { 1 }",
  ].join("\n");
  assert.deepEqual(lintNoComments("src/lib.rs", src, "rust").map((h) => h.line), []);
});

test("prose comment above an inline attribute on a non-public member still fires", () => {
  const cs = [
    "namespace Fixture;",
    "public static class Widgets",
    "{",
    "    // increments the counter",
    "    [Pure] private static int Next(int x) => x + 1;",
    "}",
  ].join("\n");
  assert.deepEqual(lintNoComments("src/Widgets.cs", cs, "csharp").map((h) => h.line), [4]);
  const rs = [
    "/// Builds a widget.",
    "#[inline] fn build() -> i32 { 1 }",
  ].join("\n");
  assert.deepEqual(lintNoComments("src/lib.rs", rs, "rust").map((h) => h.line), [1]);
});
