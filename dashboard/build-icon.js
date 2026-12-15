'use strict';

const fs = require('node:fs/promises');
const path = require('node:path');
const pngToIco = require('png-to-ico');
const sharp = require('sharp');

async function buildIcon() {
  const iconPath = path.join(__dirname, 'assets', 'neuralis.svg');
  const outputPath = path.join(__dirname, 'assets', 'neuralis.ico');
  const svg = await fs.readFile(iconPath);
  const png = await sharp(svg).resize(256, 256).png().toBuffer();
  const icon = await pngToIco(png);
  await fs.writeFile(outputPath, icon);
}

buildIcon().catch((error) => {
  console.error(`Unable to generate Windows app icon: ${error.message}`);
  process.exitCode = 1;
});