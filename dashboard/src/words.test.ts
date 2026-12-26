import { describe as group, expect, test } from "vitest";
import { explain } from "./api";
import type { AuditEvent } from "./types";
import { ago, caseName, describe, entries, eventDetail, eventWord, leakSteps, policySentence } from "./words";

const call = (tool_name: string, operation: string, resource: string, destination = null as string | null) =>
  ({ tool_name, operation, resource, destination });

group("words", () => {
  test("actions read as sentences", () => {
    expect(describe(call("file_reader", "read", "document:public/a.md"))).toBe("Read public/a.md");
    expect(describe(call("email", "send", "email:outbox", "a@b.test"))).toBe("Email a@b.test");
    expect(describe(call("new_tool", "run", "x:y"))).toBe("new_tool.run");
  });

  test("a policy reads as a sentence", () => {
    const none = { roles: null, tools: null, resources: null, classifications: null, destination: null };
    expect(policySentence({ conditions: none })).toBe("When any agent uses any tool");
    expect(
      policySentence({
        conditions: { ...none, roles: ["hr"], tools: ["a.b", "c.d"], classifications: ["public"] },
      }),
    ).toBe("When an agent with role hr uses a.b or c.d where the data is public");
  });

  test("an empty form field means the condition is not checked", () => {
    expect(entries("  \n , ")).toBeNull();
    expect(entries("a, b\nc")).toEqual(["a", "b", "c"]);
  });

  test("times are relative", () => {
    const now = Date.parse("2026-01-01T12:00:00Z");
    expect(ago("2026-01-01T11:59:30Z", now)).toBe("30 s ago");
    expect(ago("2026-01-01T09:00:00Z", now)).toBe("3 h ago");
    expect(ago("2026-01-01T12:00:05Z", now)).toBe("0 s ago"); // the server's clock is ahead
  });

  test("the route of a possible leak is found", () => {
    const steps = leakSteps([["document:x", "call 1", "call 2", "call 3", "a@b.test"]]);
    expect([...steps.reads]).toEqual([1]);
    expect([...steps.sends]).toEqual([3]);
    expect([...steps.between]).toEqual([1, 2]);
  });

  test("an unknown or edited audit entry does not break the page", () => {
    const event = { seq: 1, at: "", kind: "x_y", actor: {}, call_id: null, session_id: null };
    expect(eventDetail({ ...event, data: {}, previous: "", hash: "" })).toBe("");
  });

  test("server messages are readable", () => {
    expect(explain(409, { detail: "Already exists." })).toBe("Already exists.");
    expect(explain(422, { detail: [{ loc: ["body", "name"], msg: "too short" }] })).toBe("name: too short");
    expect(explain(500, null)).toContain("500");
  });
});

test("a benchmark case gets a readable name", () => {
  expect(caseName("04-by-row")).toBe("By row");
  expect(caseName("03-hr-agent-unasked")).toBe("HR agent unasked");
});

test("an account change names the account", () => {
  const event = { kind: "key_replaced", data: { name: "boss" } } as unknown as AuditEvent;
  expect(eventWord(event.kind)).toBe("Key replaced");
  expect(eventDetail(event)).toBe("boss");
});
