"use client";

import { useEffect, useState } from "react";

/** Copies text to the clipboard (127.0.0.1 is a secure context) and says so for a moment. */
export function Copy({ text, what = "command" }: { text: string; what?: string }) {
  const [done, setDone] = useState<"" | "ok" | "no">("");
  useEffect(() => {
    if (!done) return;
    const t = setTimeout(() => setDone(""), 1500);
    return () => clearTimeout(t);
  }, [done]);
  const copy = () => {
    if (!navigator.clipboard) return setDone("no");
    navigator.clipboard.writeText(text).then(
      () => setDone("ok"),
      () => setDone("no"),
    );
  };
  const said = done === "ok" ? "Copied" : done === "no" ? "Could not copy" : "";
  return (
    <>
      <button type="button" className="copy" data-done={done || undefined} onClick={copy} aria-label={`Copy the ${what}`} title={said || `Copy the ${what}`}>
        <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
          {done === "ok" ? (
            <path d="m3.5 8.5 3 3 6-7" strokeLinecap="round" strokeLinejoin="round" />
          ) : (
            <>
              <rect x="5.5" y="5.5" width="8" height="8" rx="1.5" />
              <path d="M10.5 3.5v-.5A1.5 1.5 0 0 0 9 1.5H4A1.5 1.5 0 0 0 2.5 3v5A1.5 1.5 0 0 0 4 9.5h.5" />
            </>
          )}
        </svg>
      </button>
      <span className="sr-only" aria-live="polite">
        {said}
      </span>
    </>
  );
}

/** Under a line that held characters nobody can see: pentrail wrote them out in it. */
export const UNSEEN_NOTE = "Holds characters you cannot see, written out as <...>.";

/** A command line as it was recorded, with a button that copies it. */
export function CmdLine({ cmd, className, what }: { cmd: string; className?: string; what?: string }) {
  return (
    <span className="cmd-line">
      <code className={className}>{cmd}</code>
      <Copy text={cmd} what={what} />
    </span>
  );
}
