import { useEffect, useRef, type KeyboardEvent, type ReactNode } from "react";

// A window over the page. The focus moves into it - to its search field, or to the window
// itself - stays in it, and goes back to where it was when the window closes.
export default function Modal({
  labelledBy,
  className,
  closeKey,
  onClose,
  children,
}: {
  labelledBy: string; // the id of its title
  className: string;
  closeKey?: string; // closes it as Escape does
  onClose: () => void;
  children: ReactNode;
}) {
  const box = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const before = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    (box.current?.querySelector<HTMLElement>("input:not([type=checkbox])") ?? box.current)?.focus();
    return () => before?.focus();
  }, []);

  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.key === "Escape" || e.key === closeKey) {
      e.preventDefault();
      onClose();
    } else if (e.key === "Tab") {
      const stops = Array.from(box.current?.querySelectorAll<HTMLElement>("a[href], button, input") ?? []);
      const at = stops.indexOf(document.activeElement as HTMLElement);
      const to = e.shiftKey ? (at <= 0 ? stops.length : at) - 1 : (at + 1) % stops.length;
      e.preventDefault();
      stops[to]?.focus();
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center bg-black/50 px-4 pt-[12vh]" onClick={onClose}>
      <div
        ref={box}
        role="dialog"
        aria-modal="true"
        aria-labelledby={labelledBy}
        tabIndex={-1}
        onClick={(e) => e.stopPropagation()}
        onKeyDown={onKeyDown}
        className={`w-full rounded-2xl border border-edge bg-panel shadow-lift outline-hidden ${className}`}
      >
        {children}
      </div>
    </div>
  );
}
