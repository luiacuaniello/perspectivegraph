import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import ViolationList from "./ViolationList";
import { asset } from "../test/asset";

const violation = (name: string, total?: number) => ({
  invariantId: "no-internet-to-unsigned-image",
  description: "No internet-exposed asset may reach an unsigned image.",
  severity: "HIGH",
  nodes: [asset({ id: name, label: "Image", name })],
  total,
});

describe("ViolationList", () => {
  it("says how many there are of a rule, and that not all are listed", () => {
    const { rerender } = render(<ViolationList violations={[violation("shop:1", 3000), violation("bank:1", 3000)]} />);
    expect(screen.getByText("3000 instances")).toBeInTheDocument();
    expect(screen.getByText("The first 2 are listed. The API has them all.")).toBeInTheDocument();

    rerender(<ViolationList violations={[violation("shop:1"), violation("bank:1")]} />);
    expect(screen.getByText("2 instances")).toBeInTheDocument();
    expect(screen.queryByText(/are listed/)).toBeNull();
  });
});
