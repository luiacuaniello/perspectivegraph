import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import AssistantView from "./AssistantView";

// The attack paths are sent to the model, so the page says which one before anybody asks. It
// said Claude, whatever the model was.
describe("AssistantView", () => {
  it("names the model that will answer", () => {
    const { container, rerender } = render(<AssistantView model="meta-llama/Llama-3.1-8B-Instruct" />);
    expect(screen.getByText("meta-llama/Llama-3.1-8B-Instruct")).toBeInTheDocument();
    expect(container).not.toHaveTextContent("Claude");

    rerender(<AssistantView />); // an older engine does not say
    expect(container).toHaveTextContent("Answers are written by the model set on this engine and grounded in your current attack paths");
  });
});
