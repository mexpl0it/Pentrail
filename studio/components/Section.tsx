import type { ReactNode } from "react";

/** A titled part of a screen: a heading, an optional count, an optional link at the end. */
export function Section({
  title,
  count,
  end,
  children,
  id,
  className,
}: {
  title: ReactNode;
  count?: number;
  end?: ReactNode;
  children: ReactNode;
  id?: string;
  className?: string;
}) {
  const hid = id ? `${id}-h` : undefined;
  return (
    <section className={className ? `sect ${className}` : "sect"} id={id} aria-labelledby={hid}>
      <div className="sect-head">
        <h2 id={hid}>{title}</h2>
        {count !== undefined ? <span className="counter">{count}</span> : null}
        {end ? <span className="end">{end}</span> : null}
      </div>
      {children}
    </section>
  );
}
