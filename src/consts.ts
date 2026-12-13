// Single source of truth for site identity. Edit here, not in every file.
export const SITE = {
  name: 'Compiled Curiosity',
  domain: 'https://www.compiledcuriosity.net',
  tagline: 'Finding and reporting vulnerabilities in open source software.',
  description:
    'Vulnerability research and responsible disclosure in open source software by dutchypoo.',
  author: 'dutchypoo',
  github: 'https://github.com/dutchypoo',
  email: 'augustwas@compiledcuriosity.net',
  // OpenPGP key for encrypted mail and for the /services intake (public/pgp.asc).
  pgp: '/pgp.asc',
  pgpFingerprint: '39F0 599D 04D9 6119 EEF8  DCED 8054 D00E AB53 871C',
  // Update this once you push the site repo (used for the "source" footer link).
  repo: 'https://github.com/dutchypoo/compiled-curiosity',
};

export const MONTHS = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
export const monthYear = (d: Date) => `${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()}`;
