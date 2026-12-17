// The shared components also compile from a sibling application's tsconfig,
// where Vite is installed only in that application's node_modules.
declare module '*.svg?raw' {
  const svg: string;
  export default svg;
}
