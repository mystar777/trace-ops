import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import './index.css';
import App from './App.tsx';

// Conditionally load focusgroup polyfill only when native support is missing
if (!Object.hasOwn(HTMLElement.prototype, 'focusGroup')) {
  import('@microsoft/focusgroup-polyfill')
    .then(({ polyfillBodyAndObserve }) => {
      polyfillBodyAndObserve();
    })
    .catch(() => {});
}

// Conditionally load popover polyfill only when native support is missing
if (!Object.hasOwn(HTMLElement.prototype, 'popover')) {
  import('@oddbird/popover-polyfill').catch(() => {});
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>
);
