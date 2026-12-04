import React from 'react';
import Layout from '@theme/Layout';
import Link from '@docusaurus/Link';

export default function Home() {
  return (
    <Layout title="Konstapel">
      <main className="container margin-vert--lg">
        <h1>Konstapel</h1>
        <p>Documentation for Konstapel, a Kubernetes compliance assessment platform.</p>
        <ul>
          <li><Link to="/docs/ARCHITECTURE">Architecture</Link></li>
          <li><Link to="/docs/vision">Vision</Link></li>
          <li><Link to="/docs/docs/">Documentation index</Link></li>
        </ul>
      </main>
    </Layout>
  );
}
