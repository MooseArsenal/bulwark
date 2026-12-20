Bundled UI fonts (no CDN). Latin subsets, woff2, loaded with `next/font/local`
in `src/app/layout.tsx`.

- Fraunces (variable, optical size + weight): SIL Open Font License 1.1
- IBM Plex Sans 400 / 600 and IBM Plex Mono 400 / 500: SIL Open Font License 1.1

The UI asks for Plex Sans 500 and 700 and Plex Mono 600 as well; those map to
the nearest bundled weight (400, 600 and 500) rather than a synthesised bold.
