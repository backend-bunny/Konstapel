import React from 'react';
import BrowserOnly from '@docusaurus/BrowserOnly';
import {useColorMode} from '@docusaurus/theme-common';
import Layout from '@theme/Layout';

const VIEWS = [
  {id: 'index', title: 'System context', height: 900},
  {id: 'containers', title: 'Containers', height: 900},
  {id: 'providers', title: 'Provider detail', height: 900},
  {id: 'security', title: 'Provider deployment and security boundaries', height: 900},
];

function Views() {
  const {colorMode} = useColorMode();
  const {LikeC4View} = require('../generated/likec4');
  return (
    <>
      {VIEWS.map((view) => (
        <section key={view.id} className="margin-bottom--lg">
          <h2>{view.title}</h2>
          <div style={{height: view.height}}>
            <LikeC4View viewId={view.id} browser colorScheme={colorMode} background="transparent" />
          </div>
        </section>
      ))}
    </>
  );
}

export default function ArchitectureViews() {
  return (
    <Layout title="Architecture views">
      <main className="container margin-vert--lg">
        <h1>Architecture views</h1>
        <p>
          These views come from one model. Each box states its status in its text:
          implemented, partial or planned. A dashed border marks a partial or planned
          part. Select a view to open the interactive viewer.
        </p>
        <BrowserOnly>{() => <Views />}</BrowserOnly>
      </main>
    </Layout>
  );
}
