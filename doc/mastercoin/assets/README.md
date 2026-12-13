# Mastercoin Brand & Logo Assets

Official vector and raster assets for the **Mastercoin Core** emblem (the iconic circular M + O mark on a sapphire-to-cobalt coin badge, with transparent background).

| File | Format | Dimensions | Intended Use |
| --- | --- | --- | --- |
| [`mastercoin-logo.svg`](mastercoin-logo.svg) | Vector SVG | Scalable (`512×512` viewBox) | Web, GitHub README, wallets, light/dark UI, print |
| [`mastercoin-logo.png`](mastercoin-logo.png) | Transparent PNG | `1024×1024` | GitHub org/repo avatar, social previews, high-DPI icons |
| [`mastercoin-logo-256.png`](mastercoin-logo-256.png) | Transparent PNG | `256×256` | Desktop icons, badges, listings |
| [`mastercoin-logo-mono.svg`](mastercoin-logo-mono.svg) | Monochrome SVG (`currentColor`) | Scalable (`512×512` viewBox) | Single-color UI icons, favicons, print |

## Color Palette

- **Highlight Sapphire:** `#0A9FE3`
- **Mastercoin Blue:** `#0066AC`
- **Deep Cobalt Navy:** `#002D69`
- **Emblem White:** `#FFFFFF` → `#EAF4FC`

## Regenerating Raster PNGs

```sh
rsvg-convert -w 1024 -h 1024 doc/mastercoin/assets/mastercoin-logo.svg -o doc/mastercoin/assets/mastercoin-logo.png
rsvg-convert -w 256 -h 256 doc/mastercoin/assets/mastercoin-logo.svg -o doc/mastercoin/assets/mastercoin-logo-256.png
```
