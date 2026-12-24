import { PixelText } from '../../theme/PixelText';

export default function ShareTab() {
  return (
    <section className="sec on" id="s-share">
      <div className="sechead">
        <h2>
          <PixelText text="SHARE" px={5} />
        </h2>
        <p>Encrypted to people, not to servers.</p>
      </div>
      <div className="glass card" id="pacshare">
        <p className="small dim">PacShare and Secure Chat Share are coming next.</p>
      </div>
    </section>
  );
}
