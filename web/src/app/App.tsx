import { useEffect, useState } from 'react';
import { crypto } from '../crypto/client';

export function App() {
  const [msg, setMsg] = useState('Loading the crypto core…');
  useEffect(() => {
    crypto.hello('Patchwork').then(setMsg, (e: Error) => setMsg(`Crypto core failed: ${e.message}`));
  }, []);
  return (
    <main
      style={{
        fontFamily: 'ui-monospace, monospace',
        color: '#ffd400',
        background: '#05060f',
        minHeight: '100vh',
        padding: 24,
      }}
    >
      <h1>PacCrypt</h1>
      <p id="hello">{msg}</p>
    </main>
  );
}
