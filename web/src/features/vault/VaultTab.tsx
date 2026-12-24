import { PixelText } from '../../theme/PixelText';

export default function VaultTab() {
  return (
    <section className="sec on" id="s-vault">
      <div className="sechead">
        <h2>
          <PixelText text="VAULT" px={5} />
        </h2>
        <p>Codes, logins, notes and keys. Patchwork only ever stores ciphertext.</p>
      </div>
      <div className="glass card">
        <p className="small dim">Your vault opens once your profile is set up.</p>
      </div>
    </section>
  );
}
