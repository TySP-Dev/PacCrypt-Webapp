import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { installArrowKeys } from '../components/arrowKeys';
import { Admin } from './Admin';
import '../theme/arcade.css';
import '../theme/app.css';
import './admin.css';

installArrowKeys();
createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <Admin />
  </StrictMode>,
);
