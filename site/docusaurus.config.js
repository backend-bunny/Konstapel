// @ts-check
/** @type {import('@docusaurus/types').Config} */
module.exports = {
  title: 'Konstapel',
  url: 'https://backend-bunny.github.io',
  baseUrl: '/Konstapel/',
  onBrokenLinks: 'throw',
  presets: [['classic', { docs: false, blog: false, theme: { customCss: './src/css/custom.css' } }]],
  themeConfig: {
    colorMode: { respectPrefersColorScheme: true },
    navbar: {
      title: 'Konstapel',
      logo: { alt: 'Konstapel', src: 'img/logo-light.svg', srcDark: 'img/logo-dark.svg' },
      items: [{ to: '/spike', label: 'Architecture', position: 'left' }],
    },
  },
};
