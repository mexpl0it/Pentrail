# The studio

pentrail in a browser window. `pentrail studio` serves the built files in `dist/` on
127.0.0.1; every screen reads a pentrail command's `--json` through `/api/`.

Next.js (App Router, static export), React and TypeScript, no UI kit. The look: GitHub
light, Vercel dark, Geist, a red signature (`app/globals.css`).

You need Node only to change it. To build:

```bash
scripts/build-studio.sh        # from the repository root: pnpm (via corepack) install + build
```

The build lands in `studio/dist/`, which is kept in git: users need no Node.

- `lib/api.ts`: the one way a screen reads pentrail (`useApi`).
- `lib/types.ts`: what each command's `--json` holds.
- `components/`: the frame, chips, sections, the loading and empty states, the views.
