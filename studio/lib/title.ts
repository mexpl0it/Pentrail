"use client";

import { useEffect } from "react";

/** The browser tab's title: how many questions wait for you, then where you are. Set again at
 * every render: Next puts the page's own title back once it has loaded. */
export function useTitle(place: string, waiting: number | undefined) {
  useEffect(() => {
    document.title = `${waiting ? `(${waiting}) ` : ""}${place ? `${place}, ` : ""}Pentrail studio`;
  });
}
