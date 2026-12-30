import type { Node } from "../api/client";

// An asset as the engine sends it, with what the test leaves out.
export const asset = (n: Pick<Node, "id" | "label" | "name"> & Partial<Node>): Node => ({
  internetExposed: false,
  crownJewel: false,
  runtimeAlert: false,
  ...n,
});
