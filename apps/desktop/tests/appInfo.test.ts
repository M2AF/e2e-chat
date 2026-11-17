import { describe, expect, it } from "vitest";
import { APP_NAME } from "../src/ui/appInfo.ts";

describe("appInfo", () => {
  it("exposes the product name", () => {
    expect(APP_NAME).toBe("Vault Chat");
  });
});
