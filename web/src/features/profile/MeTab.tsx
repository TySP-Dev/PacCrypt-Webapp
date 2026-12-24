import { PixelText } from '../../theme/PixelText';

export default function MeTab() {
  return (
    <section className="sec on" id="s-me">
      <div className="sechead">
        <h2>
          <PixelText text="ME" px={5} />
        </h2>
        <p>Your profile is a private, encrypted save. Patchwork can't read any of it.</p>
      </div>
      <div className="glass card">
        <p className="small dim">Profile settings arrive with accounts.</p>
      </div>
    </section>
  );
}
