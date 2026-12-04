import {Redirect} from '@docusaurus/router';
import useBaseUrl from '@docusaurus/useBaseUrl';
import React from 'react';

// The first preview page moved to /architecture/. Keep the old address working.
// The router does not add the base URL, so build the target with useBaseUrl.
export default function Spike() {
  return <Redirect to={useBaseUrl('/architecture/')} />;
}
