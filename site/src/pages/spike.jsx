import React from 'react';
import BrowserOnly from '@docusaurus/BrowserOnly';
import {useColorMode} from '@docusaurus/theme-common';
import Layout from '@theme/Layout';

function View() {
  const {colorMode} = useColorMode();
  const {LikeC4View} = require('../generated/likec4');
  return (
    <div style={{height: 600}}>
      <LikeC4View viewId="index" browser colorScheme={colorMode} background="transparent" />
    </div>
  );
}

export default function Spike() {
  return (
    <Layout title="Spike">
      <BrowserOnly>{() => <View />}</BrowserOnly>
    </Layout>
  );
}
