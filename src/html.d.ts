// Vite/wrangler text-module imports (share_viewer.html ships as a
// string via wrangler's Text module rule).
declare module '*.html' {
  const content: string;
  export default content;
}
