# Tatami artwork

Kurokuma (黒熊, “black bear”) is the Tatami SSH mascot. The waving guardian
wears green folding armour (*tatami gusoku*). The 田 from the top of 畳
appears on the breastplate.

| File | Use |
|---|---|
| `tatami-mark.png` | Kurokuma peeking over a green 田 |
| `tatami-face.png` | Helmeted portrait with a 田 breastplate |
| `tatami-guardian.png` | Waving guardian for the repository README |
| `tatami-{mark,face,guardian}-512.png` | Smaller 512-pixel exports for documentation |
| `favicon-master.png` | Simplified guardian head on a cream tile |
| `favicon-{16,32,48,64,180,192,512}.png` | Square icon exports at the named pixel dimensions |
| `favicon.ico` | Multi-resolution icon containing 16, 32 and 48-pixel images |


The four masters are 1254 × 1254 RGBA PNGs. The figures have transparent
backgrounds. The favicon places the helmeted head on a rounded cream tile
with transparent corners so it works on light and dark browser themes.

## Design details

Keep the round black ears, cream muzzle, and gold crescent on the helmet.
The portrait and guardian carry 田 on the breastplate. In the mark, the
bear rests its paws on the top edge of 田. Keep the frame and both strokes
continuous so that all four green panes remain distinct. The head alone
serves as the favicon.

## README placement

From the root README:

```html
<p align="center">
  <img src="assets/branding/tatami-guardian-512.png" width="256" height="256" alt="Kurokuma, a waving black bear in green folding armour with a gold crescent on the helmet and 田 on the breastplate.">
</p>
```

Use a repository-relative path so GitHub resolves the image on the current branch.

## Website icons

When these files are served under `/assets/branding/`, a website may use:

```html
<link rel="icon" href="/assets/branding/favicon.ico" sizes="16x16 32x32 48x48">
<link rel="icon" type="image/png" sizes="32x32" href="/assets/branding/favicon-32.png">
<link rel="apple-touch-icon" sizes="180x180" href="/assets/branding/favicon-180.png">
```


## Rebuild and provenance

Run `sh assets/branding/export.sh` from the repository root. It requires
ImageMagick (`magick` or `convert`) and regenerates only the size/format exports.
It never replaces the large source artwork or modifies the approved design.

The artwork was created with OpenAI image generation. See the
[Kurokuma design brief](PROMPTS.md) and the [repository license](../../LICENSE).
