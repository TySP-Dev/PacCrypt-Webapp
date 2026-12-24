import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './app/App';
import { captureShareFragment } from './features/share/fragment';

// Before anything else: read and remove a #ps1. share link from the address bar.
captureShareFragment();

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
