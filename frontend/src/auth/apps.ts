import { createContext, useContext } from "react";

// The applications that the reader's access is limited to (GET /auth/me). Empty when it is not
// limited, and with an engine that does not say. The page needs it for its words only: what the
// reader gets is decided by the engine.
export const EVERY_APP: string[] = [];

export const AppsContext = createContext<string[]>(EVERY_APP);

export const useApps = () => useContext(AppsContext);
