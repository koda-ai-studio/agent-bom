import { vendorLogo } from "@/lib/vendor-logos";
import s from "./access-investigation.module.css";

export function AccessProvider({provider}: {provider: unknown}) {
  const src = typeof provider === "string" && vendorLogo(provider);
  if (!src) return null;
  // The resolver returns only bundled SVGs, never an inventory-supplied URL.
  // eslint-disable-next-line @next/next/no-img-element
  return <img className={s.mark} width={20} height={20} alt={`${provider} logo`} src={src}/>;
}
