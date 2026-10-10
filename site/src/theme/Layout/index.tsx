import React, {useContext, type ComponentProps} from 'react';
import Layout from '@theme-original/Layout';
import {WrapInMain} from '../../lib/mainLandmark';

// Wraps the content of pages that cannot render their own <main> (see
// src/lib/mainLandmark.ts). Every other page renders exactly as before.
export default function LayoutWrapper(props: ComponentProps<typeof Layout>): React.ReactElement {
  const wrap = useContext(WrapInMain);
  if (!wrap) return <Layout {...props} />;
  return (
    <Layout {...props}>
      <main>{props.children}</main>
    </Layout>
  );
}
