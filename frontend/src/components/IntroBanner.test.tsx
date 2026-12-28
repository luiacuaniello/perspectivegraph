import { render } from "@testing-library/react";
import { expect, it } from "vitest";
import IntroBanner from "./IntroBanner";

// The list shows a priority with its band, not a percentage, and the fixes are on Today: there
// is no page called Remediation.
it("explains the number and the page that the dashboard has", () => {
  const { container } = render(<IntroBanner onDismiss={() => {}} />);
  expect(container).toHaveTextContent("The number is a priority out of 100");
  expect(container).toHaveTextContent("Today shows the fixes that remove the most risk");
  expect(container).not.toHaveTextContent(/percentage|Remediation shows/);
});
