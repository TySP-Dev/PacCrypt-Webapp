import { EncryptTool } from '../features/encrypt/EncryptTool';

export function App() {
  return (
    <main
      style={{
        fontFamily: 'ui-monospace, monospace',
        color: '#e8ecff',
        background: '#05060f',
        minHeight: '100vh',
        padding: 24,
      }}
    >
      <h1 style={{ color: '#ffd400' }}>PacCrypt</h1>
      <EncryptTool />
    </main>
  );
}
