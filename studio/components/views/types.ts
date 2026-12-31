import type { Query } from "@/lib/api";
import type { Status } from "@/lib/types";

/** What every workspace tab gets: the project and its status (read once, by the page). */
export type ViewProps = { project: string; status: Query<Status> };
