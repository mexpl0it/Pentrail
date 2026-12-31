import Link from "next/link";
import { Frame } from "@/components/Frame";

export default function NotFound() {
  return (
    <Frame>
      <div className="stack">
        <h1 className="title">Nothing here</h1>
        <p className="lede">
          This address is not part of the studio. <Link href="/">See all projects</Link>.
        </p>
      </div>
    </Frame>
  );
}
