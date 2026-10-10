import {createContext} from 'react';

// Docusaurus's Layout puts a page's content in a plain <div class="main-wrapper">;
// it is the page's job to supply the <main> landmark. Our own pages do. A page
// we do not own (the local-search plugin's /search) sets this, and the Layout
// wrapper (src/theme/Layout) then wraps its content in <main>, so the landmark
// is in the server-rendered HTML rather than added after hydration.
export const WrapInMain = createContext(false);
