import React, {type ComponentProps} from 'react';
import SearchPage from '@theme-original/SearchPage';
import {WrapInMain} from '../../lib/mainLandmark';

// The local-search plugin's page renders its results straight into Layout with
// no <main>; ask the Layout wrapper to supply it.
export default function SearchPageWrapper(props: ComponentProps<typeof SearchPage>): React.ReactElement {
  return (
    <WrapInMain.Provider value={true}>
      <SearchPage {...props} />
    </WrapInMain.Provider>
  );
}
