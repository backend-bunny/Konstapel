import React from 'react';
import BrowserOnly from '@docusaurus/BrowserOnly';
import Link from '@docusaurus/Link';
import {useColorMode} from '@docusaurus/theme-common';
import Layout from '@theme/Layout';

// The views come from docs/architecture/model.c4. The text of each box states its status.
const VIEWS = [
  {
    id: 'index',
    title: 'System context',
    text: 'This view shows the people, Konstapel and the systems around it. Kyverno, the Kubernetes API, S3 and an OCI registry are the main neighbors. The Trivy Operator is planned and is not implemented.',
  },
  {
    id: 'containers',
    title: 'Containers',
    text: 'This view shows the four executables of Konstapel: the controller, the evidence download service, the command-line tool and the C2P plugin. The controller runs the C2P library in its own process. It does not start the plugin.',
  },
  {
    id: 'providers',
    title: 'Provider detail',
    text: 'This view shows the steps inside the controller. The host freezes the scope. A provider never decides it. Then the controller collects evidence, freezes it in a capture, evaluates it, checks the namespace, converts it to OSCAL and publishes the signed package. External providers are partial: they are opt-in and cover reporting-only runs. Scan requests are not supported.',
  },
  {
    id: 'security',
    title: 'Provider deployment and security boundaries',
    text: 'This view shows who owns each identity and credential of an external provider, and which connections are allowed. The source worker and the evaluator have separate identities. No line joins them. Only the controller calls both. One ServiceAccount runs all features of the controller.',
  },
];

function Views() {
  const {colorMode} = useColorMode();
  const {LikeC4View} = require('../generated/likec4');
  return (
    <>
      {VIEWS.map((view) => (
        <section key={view.id} className="margin-bottom--lg" id={view.id}>
          <h2>{view.title}</h2>
          <p>{view.text}</p>
          <div style={{height: 900}}>
            <LikeC4View viewId={view.id} browser colorScheme={colorMode} background="transparent" />
          </div>
        </section>
      ))}
    </>
  );
}

export default function Architecture() {
  return (
    <Layout title="Architecture views" description="Interactive architecture views of Konstapel">
      <main className="container margin-vert--lg">
        <h1>Architecture views</h1>
        <p>
          These four views come from one model. Each box states its status in its text:
          implemented, partial or planned. A dashed border marks a partial or planned part.
          Select a view to open the interactive viewer.
        </p>
        <p>
          The model source is{' '}
          <a href="https://github.com/backend-bunny/Konstapel/blob/main/docs/architecture/model.c4">
            <code>docs/architecture/model.c4</code>
          </a>
          . The <Link to="/docs/docs/architecture/">architecture guide</Link> explains how to read and
          change the views, and the <Link to="/docs/ARCHITECTURE/">architecture document</Link> has
          the written description.
        </p>
        <BrowserOnly>{() => <Views />}</BrowserOnly>
      </main>
    </Layout>
  );
}
