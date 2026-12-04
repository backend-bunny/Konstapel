import {Redirect} from '@docusaurus/router';
import React from 'react';

// The first preview page moved to /architecture/. Keep the old address working.
export default function Spike() {
  return <Redirect to="/architecture/" />;
}
