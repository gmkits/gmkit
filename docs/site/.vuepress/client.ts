import { defineClientConfig } from 'vuepress/client';
import DocsLayout from './components/DocsLayout.vue';
import ApiPackageSummary from './components/ApiPackageSummary.vue';
import ApiTable from './components/ApiTable.vue';
import ApiVersionCatalog from './components/ApiVersionCatalog.vue';

export default defineClientConfig({
  layouts: { Layout: DocsLayout, NotFound: DocsLayout },
  enhance({ app }) {
    app.component('ApiPackageSummary', ApiPackageSummary);
    app.component('ApiTable', ApiTable);
    app.component('ApiVersionCatalog', ApiVersionCatalog);
  },
});
