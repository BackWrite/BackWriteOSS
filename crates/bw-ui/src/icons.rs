// SPDX-License-Identifier: Apache-2.0

//! Unique sidebar icons sourced from OpenSVG (<https://opensvg.dev>).
//! Icon IDs are preserved in each constant comment for provenance.

use crate::Page;

pub fn icon_svg(page: Page) -> &'static str {
    match page {
        Page::Overview => ICON_OUI_APP_CANVAS,
        Page::Databases => ICON_STREAMLINE_ULTIMATE_COLOR_DATABASE_HIERARCHY,
        Page::SchemaVisualizer => ICON_STREAMLINE_ULTIMATE_COLOR_DATA_FILE_GRAPH,
        Page::TableStudio => ICON_STREAMLINE_ULTIMATE_COLOR_DATA_FILE_BARS_EDIT,
        Page::Branches => ICON_FLUENT_MDL2_BRANCH_FORK_2,
        Page::Sql => ICON_OUI_APP_CODE,
        Page::Agents => ICON_BW_AGENTS_MCP,
        Page::Migrations => ICON_STREAMLINE_ULTIMATE_COLOR_DATA_TRANSFER_VERTICAL,
        Page::Snapshots => ICON_STREAMLINE_ULTIMATE_COLOR_DATABASE_SHARE_1,
        Page::Wire => ICON_CHARM_SHIELD_KEYHOLE,
        Page::Controls => ICON_CHARM_SHIELD_TICK,
        Page::Audit => ICON_OUI_APP_AUDITBEAT,
        Page::Access => ICON_BW_ACCESS,
        Page::RemoteAccess => ICON_BW_REMOTE,
        Page::Onboarding => ICON_CHARM_SHIELD_TICK,
    }
}

const ICON_BW_ACCESS: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="8" r="4"/><path d="M4 21c0-4 3.6-6 8-6s8 2 8 6"/></svg>"##;
const ICON_BW_AGENTS_MCP: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" aria-hidden="true" role="img" width="24" height="24" viewBox="0 0 24 24"><path fill="currentColor" d="M12 21q-.425 0-.712-.288T11 20t.288-.712T12 19h7v-7.1q0-2.925-2.037-4.962T12 4.9T7.038 6.938T5 11.9V17q0 .425-.288.713T4 18q-.825 0-1.412-.587T2 16v-2q0-.525.263-.987T3 12.275l.075-1.325q.2-1.7.988-3.15t1.975-2.525T8.762 3.6T12 3t3.225.6t2.725 1.663t1.975 2.512t1 3.15l.075 1.3q.475.225.738.675t.262.95v2.3q0 .5-.262.95t-.738.675V19q0 .825-.587 1.413T19 21zm-3.713-7.287Q8 13.425 8 13t.288-.712T9 12t.713.288T10 13t-.288.713T9 14t-.712-.288m6 0Q14 13.426 14 13t.288-.712T15 12t.713.288T16 13t-.288.713T15 14t-.712-.288M6.025 12.45Q5.85 9.8 7.625 7.9T12.05 6q2.225 0 3.913 1.413T18 11.025Q15.725 11 13.813 9.8t-2.938-3.25q-.4 2-1.687 3.563T6.025 12.45"></path></svg>"##;
const ICON_BW_REMOTE: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.5 1.5"/><path d="M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7L12 19"/></svg>"##;

/// OpenSVG icon `oui:app-canvas` (<https://opensvg.dev/icons/oui>)
const ICON_OUI_APP_CANVAS: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 32 32" fill="currentColor"><path fill="currentColor" d="M7 17h2v7H7zm5-3h2v10h-2zm5 2h2v8h-2zm5-2h3v2h-3zm0 4h3v2h-3zm0 4h3v2h-3z"/><path fill="currentColor" d="M30.73 24a6.5 6.5 0 0 1 .45-2.19c.337-.9.52-1.85.54-2.81a8.6 8.6 0 0 0-.54-2.81a6.5 6.5 0 0 1-.45-2.19a9.2 9.2 0 0 1 .62-2.49c.53-1.57 1.08-3.19.08-4.2s-2.41-.44-3.52.05a5.6 5.6 0 0 1-2.09.64a5 5 0 0 1-.59 0L16 .28L6.77 8a5 5 0 0 1-.59 0a5.6 5.6 0 0 1-2.09-.65C3 6.87 1.6 6.25.57 7.31s-.45 2.63.08 4.2A9.2 9.2 0 0 1 1.27 14a6.5 6.5 0 0 1-.45 2.19A8.6 8.6 0 0 0 .28 19c.02.96.203 1.91.54 2.81A6.5 6.5 0 0 1 1.27 24a9.2 9.2 0 0 1-.62 2.49c-.53 1.57-1.08 3.19-.08 4.2c.353.38.852.59 1.37.58a5.7 5.7 0 0 0 2.15-.63A5.6 5.6 0 0 1 6.18 30a7.1 7.1 0 0 1 2.29.47a8 8 0 0 0 2.62.53a7.4 7.4 0 0 0 2.47-.51A7.1 7.1 0 0 1 16 30a6.2 6.2 0 0 1 2.14.45a8 8 0 0 0 2.77.55a8.1 8.1 0 0 0 2.77-.55a6.2 6.2 0 0 1 2.14-.45a5.6 5.6 0 0 1 2.09.65c1.11.49 2.49 1.11 3.52.05s.45-2.63-.08-4.2a9.2 9.2 0 0 1-.62-2.5M21.17 7h-.26a8 8 0 0 0-2.77.55A6.2 6.2 0 0 1 16 8a6.2 6.2 0 0 1-2.14-.45A8 8 0 0 0 11.09 7h-.26L16 2.72zm8.89 22.27a4.4 4.4 0 0 1-1.34-.46a7.1 7.1 0 0 0-2.9-.82a8.1 8.1 0 0 0-2.78.55a6.1 6.1 0 0 1-2.13.45a6.2 6.2 0 0 1-2.14-.45A8 8 0 0 0 16 28a9 9 0 0 0-3.08.6a5.7 5.7 0 0 1-1.83.4a6.4 6.4 0 0 1-2-.43A8.7 8.7 0 0 0 6.18 28a7.1 7.1 0 0 0-2.9.82a10 10 0 0 1-1.28.52a6.1 6.1 0 0 1 .52-2.21c.403-1 .65-2.055.73-3.13a8.6 8.6 0 0 0-.54-2.81A6.5 6.5 0 0 1 2.27 19a6.5 6.5 0 0 1 .44-2.19c.337-.9.52-1.85.54-2.81a10.5 10.5 0 0 0-.72-3.13a9 9 0 0 1-.59-2.16H2c.447.1.88.255 1.29.46a7.1 7.1 0 0 0 2.9.82A8.1 8.1 0 0 0 9 9.44A6.1 6.1 0 0 1 11.09 9a6.1 6.1 0 0 1 2.13.45A8.1 8.1 0 0 0 16 10a8.1 8.1 0 0 0 2.78-.55A6.1 6.1 0 0 1 20.91 9a6.1 6.1 0 0 1 2.09.44a8.1 8.1 0 0 0 2.78.55a7.1 7.1 0 0 0 2.9-.82A10 10 0 0 1 30 8.66a6.1 6.1 0 0 1-.52 2.21c-.403 1-.65 2.055-.73 3.13c.02.96.203 1.91.54 2.81a6.5 6.5 0 0 1 .44 2.19a6.5 6.5 0 0 1-.44 2.19a8.6 8.6 0 0 0-.54 2.81c.078 1.074.32 2.13.72 3.13a9 9 0 0 1 .59 2.16z"/></svg>"##;

/// OpenSVG icon `streamline-ultimate-color:database-hierarchy` (<https://opensvg.dev/icons/streamline-ultimate-color>)
const ICON_STREAMLINE_ULTIMATE_COLOR_DATABASE_HIERARCHY: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="currentColor"><g fill="none"><path fill="#e3e3e3" d="M23 2.434v2.87c0 .792-1.07 1.435-2.391 1.435s-2.392-.642-2.392-1.435v-2.87"/><path stroke="#191919" stroke-linecap="round" stroke-linejoin="round" d="M23 2.434v2.87c0 .792-1.07 1.435-2.391 1.435s-2.392-.642-2.392-1.435v-2.87"/><path fill="#e3e3e3" d="M5.783 2.434v2.87c0 .792-1.07 1.435-2.392 1.435C2.071 6.739 1 6.097 1 5.304v-2.87"/><path stroke="#191919" stroke-linecap="round" stroke-linejoin="round" d="M5.783 2.434v2.87c0 .792-1.07 1.435-2.392 1.435C2.071 6.739 1 6.097 1 5.304v-2.87"/><path fill="#e3e3e3" d="M23 18.695v2.87c0 .792-1.07 1.434-2.391 1.434s-2.392-.642-2.392-1.434v-2.87"/><path stroke="#191919" stroke-linecap="round" stroke-linejoin="round" d="M23 18.695v2.87c0 .792-1.07 1.434-2.391 1.434s-2.392-.642-2.392-1.434v-2.87"/><path fill="#e3e3e3" d="M5.783 18.695v2.87c0 .792-1.07 1.434-2.392 1.434C2.071 23 1 22.359 1 21.565v-2.87"/><path stroke="#191919" stroke-linecap="round" stroke-linejoin="round" d="M5.783 18.695v2.87c0 .792-1.07 1.434-2.392 1.434C2.071 23 1 22.359 1 21.565v-2.87"/><path fill="#b2b2b2" d="M6.74 8.173v7.653c0 1.32 2.355 2.39 5.26 2.39s5.261-1.07 5.261-2.39V8.173z"/><path fill="#e3e3e3" d="M12 8.173H6.74v7.653c0 1.32 2.355 2.39 5.26 2.39z"/><path stroke="#191919" stroke-linecap="round" stroke-linejoin="round" d="M6.74 8.173v7.653c0 1.32 2.355 2.39 5.26 2.39s5.261-1.07 5.261-2.39V8.173"/><path fill="gray" stroke="#191919" stroke-linecap="round" stroke-linejoin="round" d="M12 10.566c2.906 0 5.261-1.07 5.261-2.392c0-1.32-2.355-2.39-5.26-2.39c-2.906 0-5.262 1.07-5.262 2.39S9.095 10.566 12 10.566m8.609-6.696c1.32 0 2.39-.642 2.39-1.435C23 1.643 21.93 1 20.61 1s-2.392.643-2.392 1.435s1.07 1.435 2.392 1.435m-17.219 0c1.321 0 2.392-.642 2.392-1.435C5.783 1.643 4.712 1 3.39 1S1 1.643 1 2.435S2.07 3.87 3.391 3.87m17.218 16.26c1.32 0 2.39-.641 2.39-1.434s-1.07-1.435-2.39-1.435s-2.392.643-2.392 1.435s1.07 1.435 2.392 1.435M3.391 20.13c1.321 0 2.392-.641 2.392-1.434s-1.071-1.435-2.392-1.435S1 17.904 1 18.696s1.07 1.435 2.391 1.435"/><path stroke="#191919" stroke-linecap="round" stroke-linejoin="round" d="M17.261 12c0 1.32-2.356 2.39-5.26 2.39c-2.906 0-5.262-1.069-5.262-2.39M5.6 5.857l1.475 1.475M18.4 5.857l-1.475 1.475M5.644 18.214l1.483-1.484m11.229 1.484l-1.484-1.484"/></g></svg>"##;

/// OpenSVG icon `streamline-ultimate-color:data-file-graph` (<https://opensvg.dev/icons/streamline-ultimate-color>)
const ICON_STREAMLINE_ULTIMATE_COLOR_DATA_FILE_GRAPH: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="currentColor"><g fill="none"><path fill="#e3e3e3" d="M20.809 4.826a.96.96 0 0 1 .28.676v16.542a.956.956 0 0 1-.957.956H3.868a.956.956 0 0 1-.957-.956V1.957A.957.957 0 0 1 3.868 1h12.721a.96.96 0 0 1 .67.28z"/><path fill="#fff" d="M18.86 2.877L17.258 1.28a.96.96 0 0 0-.67-.28H3.868a.957.957 0 0 0-.957.957v16.865z"/><path stroke="#191919" stroke-linecap="round" stroke-linejoin="round" d="M20.809 4.826a.96.96 0 0 1 .28.676v16.542a.956.956 0 0 1-.957.956H3.868a.956.956 0 0 1-.957-.956V1.957A.957.957 0 0 1 3.868 1h12.721a.96.96 0 0 1 .67.28z"/><path stroke="#191919" stroke-linecap="round" stroke-linejoin="round" d="m6.738 15.348l3.271-3.272a.96.96 0 0 1 1.207-.119l1.548 1.028a.956.956 0 0 0 1.228-.141l3.032-3.235"/><path stroke="#191919" stroke-linecap="round" stroke-linejoin="round" d="M6.741 7.696v10.521h10.522"/></g></svg>"##;

/// OpenSVG icon `streamline-ultimate-color:data-file-bars-edit` (<https://opensvg.dev/icons/streamline-ultimate-color>)
const ICON_STREAMLINE_ULTIMATE_COLOR_DATA_FILE_BARS_EDIT: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="currentColor"><g fill="none"><path fill="#e3e3e3" d="M18.225 23H1.965a.957.957 0 0 1-.957-.956V1.956c0-.528.428-.956.956-.956H14.68c.254 0 .497.1.677.28l3.546 3.546c.179.18.28.422.28.675v16.543a.957.957 0 0 1-.957.956"/><path fill="#fff" d="m16.95 2.872l-1.596-1.597A.96.96 0 0 0 14.678 1H1.963a.956.956 0 0 0-.957.957v16.86z"/><path stroke="#191919" stroke-linecap="round" stroke-linejoin="round" d="M10.475 23H1.962a.956.956 0 0 1-.957-.956V1.956c0-.528.429-.956.957-.956H14.68c.253 0 .497.1.676.28l3.547 3.546c.179.18.279.422.28.675v3.316m-15.8 5.574h10.314"/><path fill="#66e1ff" stroke="#191919" stroke-linecap="round" stroke-linejoin="round" d="M4.817 9.609h.957c.264 0 .478.214.478.478v4.304H4.339v-4.304c0-.264.214-.478.478-.478m7.653-.957h.956c.264 0 .478.214.478.478v5.261h-1.913v-5.26c0-.265.214-.479.479-.479"/><path fill="#ff808c" stroke="#191919" stroke-linecap="round" stroke-linejoin="round" d="M10.078 14.391V7.217a.48.48 0 0 0-.479-.478h-.956a.48.48 0 0 0-.478.478v7.174z"/><path fill="#ffbc44" stroke="#191919" stroke-linecap="round" stroke-linejoin="round" d="m22.402 14.975l-7.299 7.298l-3.587.717l.718-3.586l7.299-7.299c.79-.79 2.07-.79 2.86 0l.01.008c.79.79.79 2.072 0 2.862"/></g></svg>"##;

/// OpenSVG icon `fluent-mdl2:branch-fork-2` (<https://opensvg.dev/icons/fluent-mdl2>)
const ICON_FLUENT_MDL2_BRANCH_FORK_2: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="32" viewBox="0 0 2048 2048" fill="currentColor"><path fill="currentColor" d="M1792 320q0 57-19 109t-54 94t-82 71t-104 40q-10 101-53 190t-110 157t-156 112t-190 56v265q56 12 103 41t81 70t53 94t19 109q0 66-25 124t-69 102t-102 69t-124 25t-124-25t-102-68t-69-102t-25-125q0-57 19-109t53-93t81-71t103-41v-265q-101-12-189-56T551 981T440 824t-53-190q-56-11-103-40t-82-70t-54-94t-20-110q0-66 25-124t68-101t102-69T448 0t124 25t101 69t69 102t26 124q0 56-18 107t-52 93t-80 71t-102 42q10 84 49 155t99 124t136 82t160 30q84 0 160-29t135-82t99-124t50-156q-55-12-101-41t-80-71t-52-93t-19-108q0-66 25-124t68-101t102-69t125-26t124 25t101 69t69 102t26 124m-1536 0q0 40 15 75t41 61t61 41t75 15t75-15t61-41t41-61t15-75t-15-75t-41-61t-61-41t-75-15t-75 15t-61 41t-41 61t-15 75m896 1408q0-40-15-75t-41-61t-61-41t-75-15t-75 15t-61 41t-41 61t-15 75t15 75t41 61t61 41t75 15t75-15t61-41t41-61t15-75m320-1216q40 0 75-15t61-41t41-61t15-75t-15-75t-41-61t-61-41t-75-15t-75 15t-61 41t-41 61t-15 75t15 75t41 61t61 41t75 15"/></svg>"##;

/// OpenSVG icon `oui:app-code` (<https://opensvg.dev/icons/oui>)
const ICON_OUI_APP_CODE: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 32 32" fill="currentColor"><path fill="currentColor" d="m11.276 29l.594 2H0l7.621-14.29l.811 2.73L3.333 29zm17.644 2l-4.987-16.598A16 16 0 0 0 8.688 3l1.8 6H8.4L6 1h2.607a18 18 0 0 1 17.241 12.828L31 31z"/><path fill="currentColor" d="M12.037 14.02L16.492 29h6.827l-2.333-7.849a10 10 0 0 0-8.949-7.13M9.35 12h2.05a12 12 0 0 1 11.503 8.581L26 31H15z"/></svg>"##;

/// OpenSVG icon `streamline-ultimate-color:data-transfer-vertical` (<https://opensvg.dev/icons/streamline-ultimate-color>)
const ICON_STREAMLINE_ULTIMATE_COLOR_DATA_TRANSFER_VERTICAL: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="currentColor"><g fill="none"><path fill="#fff9bf" d="M12 21.087a9.087 9.087 0 1 0 0-18.174a9.087 9.087 0 0 0 0 18.174"/><path stroke="#191919" stroke-linecap="round" stroke-linejoin="round" d="M9.609 23V9.61m4.782 4.781V1m-.956 18.174L9.609 23l-3.826-3.826M18.218 4.826L14.39 1l-3.826 3.826"/></g></svg>"##;

/// OpenSVG icon `streamline-ultimate-color:database-share-1` (<https://opensvg.dev/icons/streamline-ultimate-color>)
const ICON_STREAMLINE_ULTIMATE_COLOR_DATABASE_SHARE_1: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="currentColor"><g fill="none"><path fill="#b2b2b2" d="M1 4.826v12.435c0 2.114 4.07 3.826 9.087 3.826c5.018 0 9.087-1.712 9.087-3.826V4.826z"/><path fill="#e3e3e3" d="M10.088 4.826H1v12.435c0 2.114 4.07 3.826 9.088 3.826z"/><path fill="gray" d="M10.088 8.652c5.019 0 9.087-1.713 9.087-3.826S15.107 1 10.088 1C5.07 1 1.001 2.713 1.001 4.826s4.069 3.826 9.087 3.826"/><path stroke="#191919" stroke-linecap="round" stroke-linejoin="round" d="M10.088 8.652c5.019 0 9.087-1.713 9.087-3.826S15.107 1 10.088 1C5.07 1 1.001 2.713 1.001 4.826s4.069 3.826 9.087 3.826m5.333 3.18c-7.107 1.766-14.42-.346-14.42-3.18m7.652 8.083C4.318 16.448 1 14.864 1 12.957"/><path stroke="#191919" stroke-linecap="round" stroke-linejoin="round" d="M9.13 21.067C4.565 20.865 1 19.238 1 17.26V4.826m18.175 0V9.13"/><path fill="#ffef5e" stroke="#191919" stroke-linecap="round" stroke-linejoin="round" d="M13.673 20.13a2.152 2.152 0 1 0 0-4.304a2.152 2.152 0 0 0 0 4.304M20.847 23a2.152 2.152 0 1 0 0-4.304a2.152 2.152 0 0 0 0 4.304m0-7.174a2.152 2.152 0 1 0 0-4.304a2.152 2.152 0 0 0 0 4.304"/><path stroke="#191919" stroke-linecap="round" stroke-linejoin="round" d="m15.515 16.874l3.491-2.095m-3.336 3.998l3.18 1.272"/></g></svg>"##;

/// OpenSVG icon `charm:shield-keyhole` (<https://opensvg.dev/icons/charm>)
const ICON_CHARM_SHIELD_KEYHOLE: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="16" viewBox="0 0 24 16" fill="currentColor"><g fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5"><path d="m8 1.75 5.25 2v5c0 2.25-2 4.5-5.25 5.5-3.25-1-5.25-3-5.25-5.5v-5z"/><path d="m8 7.25v3"/><circle cx="8" cy="6.5" r=".75" fill="currentColor"/></g></svg>"##;

/// OpenSVG icon `charm:shield-tick` (<https://opensvg.dev/icons/charm>)
const ICON_CHARM_SHIELD_TICK: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="16" viewBox="0 0 24 16" fill="currentColor"><g fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5"><path d="m8 1.75 5.25 2v5c0 2.25-2 4.5-5.25 5.5-3.25-1-5.25-3-5.25-5.5v-5z"/><polyline points="5.75 7.75 7.25 9.25 10.25 5.75"/></g></svg>"##;

/// OpenSVG icon `oui:app-auditbeat` (<https://opensvg.dev/icons/oui>)
const ICON_OUI_APP_AUDITBEAT: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 32 32" fill="currentColor"><path fill="currentColor" d="M15 0h2v32h-2z"/><path fill="currentColor" d="M0 32h13v-2H2V2h11V0H0zM19 0v2h11v28H19v2h13V0z"/></svg>"##;

/// Exact Backwrite disk + replay-loop logo from the original console BackwriteLogo.tsx.
pub const BACKWRITE_LOGO_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 385 390" fill="none"><g transform="translate(0.000000,390.000000) scale(0.100000,-0.100000)"><path d="M298 2480 c-49 -15 -96 -50 -111 -83 -21 -44 -28 -463 -9 -518 14 -41 55 -83 95 -98 40 -15 2654 -15 2694 0 73 27 123 109 123 204 0 215 -170 422 -400 486 -35 10 -312 13 -1205 15 -638 2 -1172 -1 -1187 -6z M585 1586 c-36 -15 -82 -67 -91 -100 -3 -12 -4 -119 -2 -238 3 -246 5 -253 88 -295 l44 -23 1113 0 c1110 0 1112 0 1169 21 102 38 166 122 187 244 28 162 -85 333 -254 386 -58 18 -106 19 -1142 19 -877 -1 -1088 -3 -1112 -14z M1040 773 c-35 -13 -72 -47 -90 -83 -18 -35 -20 -60 -20 -233 0 -185 1 -196 23 -228 12 -18 38 -44 56 -56 l34 -23 611 0 c669 0 677 1 781 59 67 37 157 144 179 213 50 157 19 284 -84 336 l-44 22 -716 -1 c-393 0 -722 -3 -730 -6z" fill="currentColor"/><path d="M1284 3592 c-88 -81 -204 -187 -257 -235 -85 -78 -97 -93 -97 -122 0 -27 10 -42 62 -90 33 -31 149 -140 255 -241 159 -150 200 -184 223 -184 51 0 60 27 60 182 l0 138 449 0 c491 0 559 -5 688 -52 214 -77 420 -287 521 -531 96 -229 84 -516 -29 -709 l-28 -46 68 -60 c71 -64 164 -187 184 -248 l13 -36 36 39 c171 190 267 478 255 768 -8 203 -53 380 -142 560 -154 309 -457 577 -770 679 -178 58 -180 58 -732 63 l-513 5 0 112 c0 126 -11 156 -58 156 -21 0 -64 -34 -188 -148z" fill="#00AA90"/></g></svg>"##;

/// OpenSVG icon `charm:arrow-down` (<https://opensvg.dev/icons/charm>)
const ACTION_ARROW_DOWN: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<path d="m3.25 8.75 4.5 4.5 4.5-4.5m-4.5-6v10.5"/>
</svg>"##;

/// OpenSVG icon `charm:arrow-left` (<https://opensvg.dev/icons/charm>)
const ACTION_ARROW_LEFT: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<path d="m7.25 3.75-4.5 4.5 4.5 4.5m6-4.5h-10.5"/>
</svg>"##;

/// OpenSVG icon `charm:arrow-right` (<https://opensvg.dev/icons/charm>)
const ACTION_ARROW_RIGHT: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<path d="m8.75 3.25 4.5 4.5-4.5 4.5m-6-4.5h10.5"/>
</svg>"##;

/// OpenSVG icon `charm:arrow-up` (<https://opensvg.dev/icons/charm>)
const ACTION_ARROW_UP: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<path d="m3.75 7.25 4.5-4.5 4.5 4.5m-4.5 6v-10.5"/>
</svg>"##;

/// OpenSVG icon `charm:bin` (<https://opensvg.dev/icons/charm>)
const ACTION_BIN: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<path d="m5.75 4.25v-2.5h4.5v2.5m-6.5 1v9h8.5v-9m-9.5-.5h10.5"/>
</svg>"##;

/// OpenSVG icon `charm:chart-bar` (<https://opensvg.dev/icons/charm>)
const ACTION_CHART_BAR: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<path d="m1.75 1.75v12.5h12.5m-9-3v-2.5m4 2.5v-5.5m4 5.5v-8.5"/>
</svg>"##;

/// OpenSVG icon `charm:chart-line` (<https://opensvg.dev/icons/charm>)
const ACTION_CHART_LINE: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<path d="m4.75 11.25 2.5-4.5 2.5 2.5 3.5-6m-11.5-1.5v12.5h12.5"/>
</svg>"##;

/// OpenSVG icon `charm:chevron-down` (<https://opensvg.dev/icons/charm>)
const ACTION_CHEVRON_DOWN: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<path d="m3.75 5.75 4.25 4.5 4.25-4.5"/>
</svg>"##;

/// OpenSVG icon `charm:chevron-left` (<https://opensvg.dev/icons/charm>)
const ACTION_CHEVRON_LEFT: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<path d="m10.25 3.75-4.5 4.25l4.5 4.25"/>
</svg>"##;

/// OpenSVG icon `charm:chevron-right` (<https://opensvg.dev/icons/charm>)
const ACTION_CHEVRON_RIGHT: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<path d="m5.75 12.25 4.5-4.25-4.5-4.25"/>
</svg>"##;

/// OpenSVG icon `charm:chevron-up` (<https://opensvg.dev/icons/charm>)
const ACTION_CHEVRON_UP: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<path d="m12.25 10.25-4.25-4.5-4.25 4.5"/>
</svg>"##;

/// OpenSVG icon `charm:circle-warning` (<https://opensvg.dev/icons/charm>)
const ACTION_CIRCLE_WARNING: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<circle cx="8" cy="8" r="6.25"/>
<path d="m8 10.75v0m0-6v3.5"/>
</svg>"##;

/// OpenSVG icon `charm:clock` (<https://opensvg.dev/icons/charm>)
const ACTION_CLOCK: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<circle cy="8" cx="8" r="6.25"/>
<path d="m8.25 4.75v3.5l-2.5 2"/>
</svg>"##;

/// OpenSVG icon `charm:code` (<https://opensvg.dev/icons/charm>)
const ACTION_CODE: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<path d="m5.25 11.25-3.5-3.25 3.5-3.25m5.5 6.5 3.5-3.25-3.5-3.25"/>
</svg>"##;

/// OpenSVG icon `charm:cog` (<https://opensvg.dev/icons/charm>)
const ACTION_COG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<circle cx="8" cy="8" r="1.75"/>
<path d="m6.75 1.75-.5 1.5-1.5 1-2-.5-1 2 1.5 1.5v1.5l-1.5 1.5 1 2 2-.5 1.5 1 .5 1.5h2.5l.5-1.5 1.5-1 2 .5 1-2-1.5-1.5v-1.5l1.5-1.5-1-2-2 .5-1.5-1-.5-1.5z"/>
</svg>"##;

/// OpenSVG icon `charm:copy` (<https://opensvg.dev/icons/charm>)
const ACTION_COPY: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<path d="m11.25 4.25v-2.5h-9.5v9.5h2.5m.5-6.5v9.5h9.5v-9.5z"/>
</svg>"##;

/// OpenSVG icon `charm:cross` (<https://opensvg.dev/icons/charm>)
const ACTION_CROSS: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<path d="m11.25 4.75-6.5 6.5m0-6.5 6.5 6.5"/>
</svg>"##;

/// OpenSVG icon `charm:database` (<https://opensvg.dev/icons/charm>)
const ACTION_DATABASE: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<path d="m8 1.75c-3.75 0-5.25 2-5.25 2v4.5 4s1.5 2 5.25 2 5.25-2 5.25-2v-4-4.5s-1.5-2-5.25-2z"/>
<path d="m2.75 8.25s1.5 2 5.25 2 5.25-2 5.25-2m-10.5-4s1.5 2 5.25 2 5.25-2 5.25-2"/>
</svg>"##;

/// OpenSVG icon `charm:download` (<https://opensvg.dev/icons/charm>)
const ACTION_DOWNLOAD: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<path d="m3.25 13.25h9m-8.5-6.5 4 3.5 4-3.5m-4-5v8.5"/>
</svg>"##;

/// OpenSVG icon `charm:eye-slash` (<https://opensvg.dev/icons/charm>)
const ACTION_EYE_SLASH: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<path d="m8.75 3.75c3.5.5 5.5 4.25 5.5 4.25s-.5 1.25-1.5 2.25m-2.5 1.5c-6 2-8.5-3.75-8.5-3.75s.5-1.75 3-3.25"/>
<path d="m8.625 9.08253a1.25 1.25 0 0 1 -1.64894 -.36556 1.25 1.25 0 0 1 .22046 -1.67453l.80348.95756z" fill="currentColor"/>
<path d="m3.75 1.75 8.5 12.5"/>
</svg>"##;

/// OpenSVG icon `charm:eye` (<https://opensvg.dev/icons/charm>)
const ACTION_EYE: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<path d="m1.75 8s2-4.25 6.25-4.25 6.25 4.25 6.25 4.25-2 4.25-6.25 4.25-6.25-4.25-6.25-4.25z"/>
<circle cx="8" cy="8" r="1.25" fill="currentColor"/>
</svg>"##;

/// OpenSVG icon `charm:file-code` (<https://opensvg.dev/icons/charm>)
const ACTION_FILE_CODE: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<polyline points="2.75 4.75,2.75 1.75,8.25 1.75,13.25 6.75,13.25 14.25,2.75 14.25"/>
<path d="m6.25 7.75 2 1.75-2 1.75m-2.5-3.5-2 1.75 2 1.75"/>
</svg>"##;

/// OpenSVG icon `charm:file` (<https://opensvg.dev/icons/charm>)
const ACTION_FILE: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<polygon points="2.75 1.75,8.25 1.75,13.25 6.75,13.25 14.25,2.75 14.25"/>
<polyline points="7.75 2.25,7.75 7.25,12.75 7.25"/>
</svg>"##;

/// OpenSVG icon `charm:filter` (<https://opensvg.dev/icons/charm>)
const ACTION_FILTER: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<polygon points="1.75 1.75,14.25 1.75,14.25 3.25,9.25 8.75,9.25 12.75,6.75 14.25,6.75 8.75,1.75 3.25"/>
</svg>"##;

/// OpenSVG icon `charm:floppy-disk` (<https://opensvg.dev/icons/charm>)
const ACTION_FLOPPY_DISK: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<polygon points="2.75 2.75,2.75 13.25,13.25 13.25,13.25 5.75,10.25 2.75"/>
<polyline points="5.75 13.25,5.75 9.75,10.25 9.75,10.25 13.25"/>
</svg>"##;

/// OpenSVG icon `charm:folder` (<https://opensvg.dev/icons/charm>)
const ACTION_FOLDER: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<polygon points="1.75 2.75,1.75 13.25,14.25 13.25,14.25 4.75,8.25 4.75,6.75 2.75"/>
</svg>"##;

/// OpenSVG icon `charm:globe` (<https://opensvg.dev/icons/charm>)
const ACTION_GLOBE: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5"><circle cy="8" cx="8" r="6.25" />
<path d="m2 8.25h12"/>
<path d="m8.25 14.2c2.75-3.2 2.75-9.2 0-12.4"/>
<path d="m7.75 14.2c-2.75-3.2-2.75-9.2 0-12.4"/>
</svg>"##;

/// OpenSVG icon `charm:grab-horizontal` (<https://opensvg.dev/icons/charm>)
const ACTION_GRAB_HORIZONTAL: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<circle cy="5.5" cx="2.5" r=".75"/>
<circle cy="5.5" cx="8" r=".75"/>
<circle cy="5.5" cx="13.5" r=".75"/>
<circle cy="10.5" cx="2.5" r=".75"/>
<circle cy="10.5" cx="8" r=".75"/>
<circle cy="10.5" cx="13.5" r=".75"/>
</svg>"##;

/// OpenSVG icon `charm:grab-vertical` (<https://opensvg.dev/icons/charm>)
const ACTION_GRAB_VERTICAL: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<circle cy="2.5" cx="5.5" r=".75"/>
<circle cy="8" cx="5.5" r=".75"/>
<circle cy="13.5" cx="5.5" r=".75"/>
<circle cy="2.5" cx="10.4957" r=".75"/>
<circle cy="8" cx="10.4957" r=".75"/>
<circle cy="13.5" cx="10.4957" r=".75"/>
</svg>"##;

/// OpenSVG icon `charm:heart` (<https://opensvg.dev/icons/charm>)
const ACTION_HEART: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<path d="m3.25 9.75c3 3.5 4.75 4.5 4.75 4.5s1.75-1 4.75-4.5 1-7-1.5-7-3.25 3-3.25 3-.75-3-3.25-3-4.5 3.5-1.5 7z"/>
</svg>"##;

/// OpenSVG icon `charm:info` (<https://opensvg.dev/icons/charm>)
const ACTION_INFO: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<circle cy="8" cx="8" r="6.25"/>
<path d="m8 5.25v0m0 6v-3.5"/>
</svg>"##;

/// OpenSVG icon `charm:layout-columns` (<https://opensvg.dev/icons/charm>)
const ACTION_LAYOUT_COLUMNS: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<rect height="10.5" width="12.5" y="2.75" x="1.75"/>
<line x1="8" y1="3.25" x2="8" y2="12.75"/>
</svg>"##;

/// OpenSVG icon `charm:layout-sidebar` (<https://opensvg.dev/icons/charm>)
const ACTION_LAYOUT_SIDEBAR: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<rect height="10.5" width="12.5" y="2.75" x="1.75"/>
<path d="m6.25 3v9.5"/>
</svg>"##;

/// OpenSVG icon `charm:lightning-bolt` (<https://opensvg.dev/icons/charm>)
const ACTION_LIGHTNING_BOLT: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<polygon points="9.25 1.75,2.75 9.25,7.25 9.75,6.75 14.25,13.25 6.75,8.75 6.25"/>
</svg>"##;

/// OpenSVG icon `charm:link-external` (<https://opensvg.dev/icons/charm>)
const ACTION_LINK_EXTERNAL: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<polyline points="8.25 2.75,2.75 2.75,2.75 13.25,13.25 13.25,13.25 7.75"/>
<path d="m13.25 2.75-5.5 5.5m3-6.5h3.5v3.5"/>
</svg>"##;

/// OpenSVG icon `charm:link` (<https://opensvg.dev/icons/charm>)
const ACTION_LINK: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<path d="m9.75 4.75c3 0 4.5 1.5 4.5 3.25s-1.5 3.25-4.5 3.25m-4-3.25h4.5m-4-3.25c-3 0-4.5 1.5-4.5 3.25s1.5 3.25 4.5 3.25"/>
</svg>"##;

/// OpenSVG icon `charm:media-pause` (<https://opensvg.dev/icons/charm>)
const ACTION_MEDIA_PAUSE: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<rect height="10.5" width="3.5" y="2.75" x="2.75"/>
<rect height="10.5" width="3.5" y="2.75" x="9.75"/>
</svg>"##;

/// OpenSVG icon `charm:media-play` (<https://opensvg.dev/icons/charm>)
const ACTION_MEDIA_PLAY: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<polygon points="2.75 2.75,2.75 13.25,12.25 8"/>
</svg>"##;

/// OpenSVG icon `charm:menu-hamburger` (<https://opensvg.dev/icons/charm>)
const ACTION_MENU_HAMBURGER: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<path d="m2.75 12.25h10.5m-10.5-4h10.5m-10.5-4h10.5"/>
</svg>"##;

/// OpenSVG icon `charm:menu-kebab` (<https://opensvg.dev/icons/charm>)
const ACTION_MENU_KEBAB: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<circle cx="8" cy="2.5" r=".75"/>
<circle cx="8" cy="8" r=".75"/>
<circle cx="8" cy="13.5" r=".75"/>
</svg>"##;

/// OpenSVG icon `charm:moon` (<https://opensvg.dev/icons/charm>)
const ACTION_MOON: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<path d="m1.75 8c0 3.45 2.8 6.25 6.25 6.25 3.41-.0027 6.25-3 6.25-6-1 .5-4 1.5-6-.5s-1-5-.5-6c-3 0-6 2.84-6 6.25z"/>
</svg>"##;

/// OpenSVG icon `charm:padlock` (<https://opensvg.dev/icons/charm>)
const ACTION_PADLOCK: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<rect height="7.5" width="10.5" y="6.75" x="2.75"/>
<path d="m4.75 6.25s-1-4.5 3.25-4.5 3.25 4.5 3.25 4.5"/>
</svg>"##;

/// OpenSVG icon `charm:pencil` (<https://opensvg.dev/icons/charm>)
const ACTION_PENCIL: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<polygon points="1.75 11.25,1.75 14.25,4.75 14.25,14.25 4.75,11.25 1.75"/>
<line x1="8.75" y1="4.75" x2="11.25" y2="7.25"/>
</svg>"##;

/// OpenSVG icon `charm:plus` (<https://opensvg.dev/icons/charm>)
const ACTION_PLUS: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<path d="m12.75 7.75h-10m5-5v10"/>
</svg>"##;

/// OpenSVG icon `charm:refresh` (<https://opensvg.dev/icons/charm>)
const ACTION_REFRESH: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<path d="m4.75 10.75h-3m12.5-2c0 3-2.79822 5.5-6.25 5.5-3.75 0-6.25-3.5-6.25-3.5v3.5m9.5-9h3m-12.5 2c0-3 2.79822-5.5 6.25-5.5 3.75 0 6.25 3.5 6.25 3.5v-3.5"/>
</svg>"##;

/// OpenSVG icon `charm:rotate-clockwise` (<https://opensvg.dev/icons/charm>)
const ACTION_ROTATE_CLOCKWISE: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<path d="m11.25 5.25h3m0 3.5c0 2.5-2.79822 5.5-6.25 5.5s-6.25-2.7982-6.25-6.25c0-3.45178 2.79822-6.25 6.25-6.25 3.75 0 6.25 3.5 6.25 3.5v-3.5"/>
</svg>"##;

/// OpenSVG icon `charm:screen-maximise` (<https://opensvg.dev/icons/charm>)
const ACTION_SCREEN_MAXIMISE: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<path d="m5.25 14.25h-3.5v-3.5m12.5 0v3.5h-3.5m0-12.5h3.5v3.5m-12.5 0v-3.5h3.5"/>
</svg>"##;

/// OpenSVG icon `charm:search` (<https://opensvg.dev/icons/charm>)
const ACTION_SEARCH: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<path d="m11.25 11.25 3 3"/>
<circle cx="7.5" cy="7.5" r="4.75"/>
</svg>"##;

/// OpenSVG icon `charm:share` (<https://opensvg.dev/icons/charm>)
const ACTION_SHARE: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<circle cx="4" cy="8" r="2.25"/>
<circle cx="12" cy="12" r="2.25"/>
<circle cx="12" cy="4" r="2.25"/>
<path d="m6 9 4 2m-4-4 4-2"/>
</svg>"##;

/// OpenSVG icon `charm:star` (<https://opensvg.dev/icons/charm>)
const ACTION_STAR: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<polygon points="8 1.75,5.75 5.75,1.75 6.25,4.75 9.75,3.75 14.25,8.00 12.25,12.25 14.25,11.25 9.75,14.25 6.25,10.25 5.75"/>
</svg>"##;

/// OpenSVG icon `charm:sun` (<https://opensvg.dev/icons/charm>)
const ACTION_SUN: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<circle cy="8" cx="8" r="3.25"/>
<path d="m2.75 13.25.5-.5m9.5 0 .5.5m-.5-10 .5-.5m-10 .5-.5-.5m-.50 5.25h-1m13.5 0h-1m-5.75 5.75v1m0-13.5v1"/>
</svg>"##;

/// OpenSVG icon `charm:swap-vertical` (<https://opensvg.dev/icons/charm>)
const ACTION_SWAP_VERTICAL: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5"><path d="m7.75 5.75-3-3-3 3m3 7.5v-10.5m9.5 7.5-3 3-3-3m3-7.5v10.5"/>
</svg>"##;

/// OpenSVG icon `charm:terminal` (<https://opensvg.dev/icons/charm>)
const ACTION_TERMINAL: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<rect height="10.5" width="12.5" y="2.75" x="1.75"/>
<path d="m8.75 10.25h2.5m-6.5-4.5 2.5 2.25-2.5 2.25"/>
</svg>"##;

/// OpenSVG icon `charm:tick` (<https://opensvg.dev/icons/charm>)
const ACTION_TICK: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<polyline points="2.75 8.75,6.25 12.25,13.25 4.75"/>
</svg>"##;

/// OpenSVG icon `charm:upload` (<https://opensvg.dev/icons/charm>)
const ACTION_UPLOAD: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<path d="m3.75 2.75h9m-8.5 6.5 4-3.5 4 3.5m-4 5v-8.5"/>
</svg>"##;

/// OpenSVG icon `charm:zoom-in` (<https://opensvg.dev/icons/charm>)
const ACTION_ZOOM_IN: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<circle cx="7.5" cy="7.5" r="4.75"/>
<path d="m9.25 7.49992h-3.5m1.74992-1.74992v3.5m3.75008 2 3 3"/>
</svg>"##;

/// OpenSVG icon `charm:zoom-out` (<https://opensvg.dev/icons/charm>)
const ACTION_ZOOM_OUT: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<circle cx="7.5" cy="7.5" r="4.75"/>
<path d="m9.25 7.49992h-3.5m5.5 3.75008 3 3"/>
</svg>"##;

/// OpenSVG icon `charm:hash` (<https://opensvg.dev/icons/charm>)
const ACTION_HASH: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<path d="m2.75 10.25h9.5m-8.5-4.5h9.5m-2.5-4-1.5 12.5m-2.5-12.5-1.5 12.5"/>
</svg>"##;

/// OpenSVG icon `charm:calendar` (<https://opensvg.dev/icons/charm>)
const ACTION_CALENDAR: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<rect height="10.5" width="12.5" y="3.75" x="1.75"/>
<path d="m11.25 1.75v1.5m-6.5-1.5v1.5m-2.5 4h11.5"/>
</svg>"##;

/// OpenSVG icon `charm:key` (<https://opensvg.dev/icons/charm>)
const ACTION_KEY: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.1" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5">
<path d="m10 1.75c-2.34721 0-4.25 1.90279-4.25 4.25.00023.37267.04949.74369.14648 1.10352l-4.14648 4.14648v3h3v-1.5h1.5v-1.5h1.5l1.15039-1.15039c.35839.0980.72808.1486 1.09961.1504 2.3472 0 4.25-1.90279 4.25-4.25s-1.9028-4.25-4.25-4.25z"/>
<circle cx="10.75" cy="5.25" r="0.5" fill="currentColor"/>
</svg>"##;

/// Starter-template icon supplied for the SQL Scratchpad starter library.
const ACTION_STARTER_TEMPLATE: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="currentColor"><path fill="currentColor" d="M21.678.521c-1.032-.92-2.28-.55-3.513.544a9 9 0 0 0-.547.535c-2.109 2.237-4.066 6.38-4.674 9.544c.237.48.422 1.093.544 1.561a13 13 0 0 1 .164.703s-.019-.071-.096-.296l-.05-.146l-.033-.08c-.138-.32-.518-.995-.686-1.289c-.143.423-.27.818-.376 1.176c.484.884.778 2.4.778 2.4s-.025-.099-.147-.442c-.107-.303-.644-1.244-.772-1.464c-.217.804-.304 1.346-.226 1.478c.152.256.296.698.422 1.186c.286 1.1.485 2.44.485 2.44l.017.224a22 22 0 0 0 .056 2.748c.095 1.146.273 2.13.5 2.657l.155-.084c-.334-1.038-.47-2.399-.41-3.967c.09-2.398.642-5.29 1.661-8.304c1.723-4.55 4.113-8.201 6.3-9.945c-1.993 1.8-4.692 7.63-5.5 9.788c-.904 2.416-1.545 4.684-1.931 6.857c.666-2.037 2.821-2.912 2.821-2.912s1.057-1.304 2.292-3.166c-.74.169-1.955.458-2.362.629c-.6.251-.762.337-.762.337s1.945-1.184 3.613-1.72C21.695 7.9 24.195 2.767 21.678.521m-18.573.543A1.84 1.84 0 0 0 1.27 2.9v16.608a1.84 1.84 0 0 0 1.835 1.834h9.418a23 23 0 0 1-.052-2.707c-.006-.062-.011-.141-.016-.2a27 27 0 0 0-.473-2.378c-.121-.47-.275-.898-.369-1.057c-.116-.197-.098-.31-.097-.432c0-.12.015-.245.037-.386a10 10 0 0 1 .234-1.045l.217-.028c-.017-.035-.014-.065-.031-.097l-.041-.381a33 33 0 0 1 .382-1.194l.2-.019c-.008-.016-.01-.038-.018-.053l-.043-.316c.63-3.28 2.587-7.443 4.8-9.791c.066-.069.133-.128.198-.194Z"></path></svg>"##;

/// Explain/query-plan lightbulb icon supplied for the SQL Scratchpad toolbar and plan tab.
const ACTION_EXPLAIN_LIGHTBULB: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="currentColor"><path fill="currentColor" d="M12.339 2.009L12 4a6 6 0 0 0-4.686 9.748c.086.107.806.853.917.974c.997 1.084 1.61 2.076 1.742 3.278h4.054c.132-1.201.745-2.193 1.74-3.277c.113-.122.83-.866.917-.973A5.97 5.97 0 0 0 18 10l1.99-.34q.009.17.01.34a7.97 7.97 0 0 1-1.756 5.001C17.624 15.774 16 17 16 18.5V21a2 2 0 0 1-2 2h-4a2 2 0 0 1-2-2v-2.5c0-1.5-1.625-2.727-2.246-3.501a8 8 0 0 1 6.585-12.99M10 21h4v-1h-4zM17.53.328a.507.507 0 0 1 .94 0l.254.612a4.37 4.37 0 0 0 2.25 2.326l.718.32a.53.53 0 0 1 0 .962l-.76.338a4.36 4.36 0 0 0-2.218 2.251l-.247.565a.506.506 0 0 1-.934 0l-.246-.565a4.36 4.36 0 0 0-2.22-2.251l-.76-.338a.53.53 0 0 1 0-.963l.718-.32A4.37 4.37 0 0 0 17.276.94z"></path></svg>"##;

/// Table-definition icon supplied for the SQL Scratchpad Table Definition tab.
const ACTION_TABLE_DEFINITION: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" aria-hidden="true" viewBox="0 0 2048 2048" width="16" height="16" fill="none"><path fill="currentColor" d="M128 256h1664v1536H128zm640 768v256h384v-256zm384-128V640H768v256zm-512 0V640H256v256zm-384 128v256h384v-256zm384 640v-256H256v256zm512 0v-256H768v256zm512 0v-256h-384v256zm0-384v-256h-384v256zm0-384V640h-384v256zM256 512h1408V384H256z"></path></svg>"##;

/// Visual-chart icon supplied for the SQL Scratchpad Visual Chart tab.
const ACTION_VISUAL_CHART: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" aria-hidden="true" viewBox="0 0 2048 2048" width="16" height="16" fill="none"><path fill="currentColor" d="M168 1664h856v128H0V384q0-27 10-50t27-40t41-28t50-10h352q45 0 77 9t58 24t46 31t40 31t44 23t55 10h736q26 0 49 10t41 27t28 41t10 50v256h256q26 0 49 10t41 27t28 41t10 49q0 30-14 58l-99 199h-143l128-256H552zm-40-207l309-618q17-33 47-52t68-19h984V512H800q-45 0-77-9t-58-24t-46-31t-40-31t-44-23t-55-10H128zm1792-49h128v640h-128zm-256-128h128v768h-128zm-256 256h128v512h-128zm-256 256h128v256h-128z"></path></svg>"##;

/// Unique action/arrow icons from the OpenSVG Charm collection (<https://opensvg.dev/icons/charm>).
/// View-mode SVGs supplied by the user; sizing and color inherit from the UI.
pub const VIEW_CARDS: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" aria-hidden="true" viewBox="0 0 24 24"><path fill="currentColor" d="m21.47 4.35l-1.34-.56v9.03l2.43-5.86c.41-1.02-.06-2.19-1.09-2.61m-19.5 3.7L6.93 20a2.01 2.01 0 0 0 1.81 1.26c.26 0 .53-.05.79-.16l7.37-3.05c.75-.31 1.21-1.05 1.23-1.79c.01-.26-.04-.55-.13-.81L13 3.5a1.95 1.95 0 0 0-1.81-1.25c-.26 0-.52.06-.77.15L3.06 5.45a1.994 1.994 0 0 0-1.09 2.6m16.15-3.8a2 2 0 0 0-2-2h-1.45l3.45 8.34"/></svg>"#;
pub const VIEW_TABLE: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" aria-hidden="true" viewBox="0 0 15 15"><path fill="currentColor" d="M0 1.5A1.5 1.5 0 0 1 1.5 0H4v4H0zM0 5v8.5A1.5 1.5 0 0 0 1.5 15H4V5zm5 10h8.5a1.5 1.5 0 0 0 1.5-1.5V5H5zM15 4V1.5A1.5 1.5 0 0 0 13.5 0H5v4z"/></svg>"#;
pub const VIEW_TREE: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" aria-hidden="true" viewBox="0 0 16 16"><path fill="currentColor" fill-rule="evenodd" d="M6.146 2.153a.5.5 0 0 1 .354-.146h3a.5.5 0 0 1 .5.5V4.51a.5.5 0 0 1-.5.5H8.497V7h4.5a.5.5 0 0 1 .5.5V10H14.5a.5.5 0 0 1 .5.5v2a.5.5 0 0 1-.5.5h-3a.5.5 0 0 1-.5-.5v-2a.5.5 0 0 1 .5-.5h.997V8h-4v2H9.5a.5.5 0 0 1 .5.5v2a.5.5 0 0 1-.5.5h-3a.5.5 0 0 1-.5-.5v-2a.5.5 0 0 1 .5-.5h.997V8h-4v2H4.5a.5.5 0 0 1 .5.5v2a.5.5 0 0 1-.5.5h-3a.5.5 0 0 1-.5-.5v-2a.5.5 0 0 1 .5-.5h.997V7.5a.5.5 0 0 1 .5-.5h4.5V5.01H6.5a.5.5 0 0 1-.5-.5V2.508a.5.5 0 0 1 .146-.354" clip-rule="evenodd"/></svg>"#;

const ACTION_SHIELD_TICK: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3 4.5 6v5.2c0 4.5 3.1 7.9 7.5 9.8 4.4-1.9 7.5-5.3 7.5-9.8V6z"/><path d="m8.5 12 2.4 2.4 4.6-4.8"/></svg>"##;
const ACTION_SPARKLES: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="m12 3 1.6 4.4L18 9l-4.4 1.6L12 15l-1.6-4.4L6 9l4.4-1.6z"/><path d="M19 15l.8 2.2L22 18l-2.2.8L19 21l-.8-2.2L16 18l2.2-.8zM5 3l.7 1.8L7.5 5.5l-1.8.7L5 8l-.7-1.8L2.5 5.5l1.8-.7z"/></svg>"##;
const ACTION_CAMERA: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 7h3l1.5-2h7L17 7h3a1 1 0 0 1 1 1v10a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V8a1 1 0 0 1 1-1z"/><circle cx="12" cy="13" r="3.2"/></svg>"##;
const ACTION_SERVER: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="6" rx="1.5"/><rect x="3" y="14" width="18" height="6" rx="1.5"/><path d="M7 7h.01M7 17h.01M11 7h5M11 17h5"/></svg>"##;
const ACTION_LAYOUT_ROWS: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="4" rx="1"/><rect x="3" y="10" width="18" height="4" rx="1"/><rect x="3" y="16" width="18" height="4" rx="1"/></svg>"##;
const ACTION_STOP: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="currentColor"><rect x="5" y="5" width="14" height="14" rx="2"/></svg>"##;

pub const WINDOW_MINIMIZE_SVG: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" aria-hidden="true" role="img" viewBox="0 0 24 24"><path fill="currentColor" d="M9 9H3V7h4V3h2zm0 6H3v2h4v4h2zm12 0h-6v6h2v-4h4zm-6-6h6V7h-4V3h-2z"></path></svg>"#;
pub const WINDOW_MAXIMIZE_SVG: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" aria-hidden="true" role="img" viewBox="0 0 24 24"><path fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5" d="M7 4H4v3m13-3h3v3M7 20H4v-3m13 3h3v-3"></path></svg>"#;
pub const WINDOW_CLOSE_SVG: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" aria-hidden="true" role="img" viewBox="0 0 24 24"><path fill="currentColor" d="M19 3H5a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V5a2 2 0 0 0-2-2m-3.4 14L12 13.4L8.4 17L7 15.6l3.6-3.6L7 8.4L8.4 7l3.6 3.6L15.6 7L17 8.4L13.4 12l3.6 3.6z"></path></svg>"#;

pub fn action_icon(name: &str) -> &'static str {
    match name {
        "arrow-down" => ACTION_ARROW_DOWN,
        "arrow-left" => ACTION_ARROW_LEFT,
        "arrow-right" => ACTION_ARROW_RIGHT,
        "arrow-up" => ACTION_ARROW_UP,
        "bin" => ACTION_BIN,
        "chart-bar" => ACTION_CHART_BAR,
        "chart-line" => ACTION_CHART_LINE,
        "chevron-down" => ACTION_CHEVRON_DOWN,
        "chevron-left" => ACTION_CHEVRON_LEFT,
        "chevron-right" => ACTION_CHEVRON_RIGHT,
        "chevron-up" => ACTION_CHEVRON_UP,
        "circle-warning" => ACTION_CIRCLE_WARNING,
        "clock" => ACTION_CLOCK,
        "code" => ACTION_CODE,
        "cog" => ACTION_COG,
        "copy" => ACTION_COPY,
        "cross" => ACTION_CROSS,
        "database" => ACTION_DATABASE,
        "download" => ACTION_DOWNLOAD,
        "eye-slash" => ACTION_EYE_SLASH,
        "eye" => ACTION_EYE,
        "file-code" => ACTION_FILE_CODE,
        "file" => ACTION_FILE,
        "filter" => ACTION_FILTER,
        "floppy-disk" => ACTION_FLOPPY_DISK,
        "folder" => ACTION_FOLDER,
        "globe" => ACTION_GLOBE,
        "grab-horizontal" => ACTION_GRAB_HORIZONTAL,
        "grab-vertical" => ACTION_GRAB_VERTICAL,
        "heart" => ACTION_HEART,
        "info" => ACTION_INFO,
        "layout-columns" => ACTION_LAYOUT_COLUMNS,
        "layout-grid" | "cards" => VIEW_CARDS,
        "table" | "list" => VIEW_TABLE,
        "tree" | "lineage" | "git-branch" => VIEW_TREE,
        "layout-sidebar" => ACTION_LAYOUT_SIDEBAR,
        "lightning-bolt" => ACTION_LIGHTNING_BOLT,
        "link-external" => ACTION_LINK_EXTERNAL,
        "link" => ACTION_LINK,
        "media-pause" => ACTION_MEDIA_PAUSE,
        "media-play" => ACTION_MEDIA_PLAY,
        "menu-hamburger" => ACTION_MENU_HAMBURGER,
        "menu-kebab" => ACTION_MENU_KEBAB,
        "moon" => ACTION_MOON,
        "padlock" => ACTION_PADLOCK,
        "pencil" => ACTION_PENCIL,
        "plus" => ACTION_PLUS,
        "refresh" => ACTION_REFRESH,
        "rotate-clockwise" => ACTION_ROTATE_CLOCKWISE,
        "screen-maximise" => ACTION_SCREEN_MAXIMISE,
        "camera" => ACTION_CAMERA,
        "shield-tick" | "shield-check" => ACTION_SHIELD_TICK,
        "sparkles" => ACTION_SPARKLES,
        "server" => ACTION_SERVER,
        "layout-rows" => ACTION_LAYOUT_ROWS,
        "stop" => ACTION_STOP,
        "search" => ACTION_SEARCH,
        "share" => ACTION_SHARE,
        "star" => ACTION_STAR,
        "sun" => ACTION_SUN,
        "swap-vertical" => ACTION_SWAP_VERTICAL,
        "terminal" => ACTION_TERMINAL,
        "tick" => ACTION_TICK,
        "upload" => ACTION_UPLOAD,
        "zoom-in" => ACTION_ZOOM_IN,
        "zoom-out" => ACTION_ZOOM_OUT,
        "hash" => ACTION_HASH,
        "calendar" => ACTION_CALENDAR,
        "key" => ACTION_KEY,
        "starter-template" => ACTION_STARTER_TEMPLATE,
        "explain" => ACTION_EXPLAIN_LIGHTBULB,
        "results-table" => VIEW_TABLE,
        "table-definition" => ACTION_TABLE_DEFINITION,
        "visual-chart" => ACTION_VISUAL_CHART,
        _ => "",
    }
}

/// Sign-in action icon (door with arrow) used on auth and account buttons.
pub const LOGIN_ICON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" aria-hidden="true" width="20" height="20" viewBox="0 0 24 24"><g fill="none"><path stroke="currentColor" stroke-width="2" d="M7 7.132v-.52c0-2.146 0-3.219.69-3.817s1.751-.446 3.876-.143l4.282.612c2.457.351 3.685.526 4.418 1.372S21 6.723 21 9.204v5.592c0 2.481 0 3.722-.734 4.568c-.733.846-1.961 1.021-4.417 1.372l-4.283.612c-2.125.303-3.187.455-3.876-.143S7 19.534 7 17.388v-.322"></path><path fill="currentColor" d="m16 12l.78-.625l.5.625l-.5.625zM4 13a1 1 0 1 1 0-2zm8.78-6.625l4 5l-1.56 1.25l-4-5zm4 6.25l-4 5l-1.56-1.25l4-5zM16 13H4v-2h12z"></path></g></svg>"##;

/// Sign-up action icon (circle with arrow) used on auth and account buttons.
pub const SIGNUP_ICON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" aria-hidden="true" width="20" height="20" viewBox="0 0 24 24"><g fill="none"><path stroke="currentColor" stroke-width="2" d="M4.929 19.071a10 10 0 1 0 0-14.142"></path><path fill="currentColor" d="m15 12l.78-.625l.5.625l-.5.625zM3 13a1 1 0 1 1 0-2zm8.78-6.625l4 5l-1.56 1.25l-4-5zm4 6.25l-4 5l-1.56-1.25l4-5zM15 13H3v-2h12z"></path></g></svg>"##;

/// User silhouette icon for the auth username input.
pub const AUTH_USER_ICON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" aria-hidden="true" role="img" width="18" height="18" viewBox="0 0 24 24"><path fill="currentColor" d="M12 13c2.396 0 4.575.694 6.178 1.671c.8.49 1.484 1.065 1.978 1.69c.486.616.844 1.352.844 2.139c0 .845-.411 1.511-1.003 1.986c-.56.45-1.299.748-2.084.956c-1.578.417-3.684.558-5.913.558s-4.335-.14-5.913-.558c-.785-.208-1.524-.506-2.084-.956C3.41 20.01 3 19.345 3 18.5c0-.787.358-1.523.844-2.139c.494-.625 1.177-1.2 1.978-1.69C7.425 13.694 9.605 13 12 13"></path><path fill="currentColor" d="M12 2c3.849 0 6.255 4.167 4.33 7.5A5 5 0 0 1 12 12c-3.849 0-6.255-4.167-4.33-7.5A5 5 0 0 1 12 2" opacity=".3"></path></svg>"##;

/// Open eye icon for revealing password inputs.
pub const AUTH_EYE_SHOW_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" aria-hidden="true" role="img" width="18" height="18" viewBox="0 0 24 24"><path fill="currentColor" d="M21.821 12.43c-.083-.119-2.062-2.944-4.793-4.875C15.612 6.552 13.826 6 12 6s-3.611.552-5.03 1.555c-2.731 1.931-4.708 4.756-4.791 4.875a1 1 0 0 0 0 1.141c.083.119 2.06 2.944 4.791 4.875C8.389 19.448 10.175 20 12 20s3.612-.552 5.028-1.555c2.731-1.931 4.71-4.756 4.793-4.875a1 1 0 0 0 0-1.14M12 16.5c-1.934 0-3.5-1.57-3.5-3.5c0-1.934 1.566-3.5 3.5-3.5c1.93 0 3.5 1.566 3.5 3.5c0 1.93-1.57 3.5-3.5 3.5m2-3.5c0 1.102-.898 2-2 2a2 2 0 1 1 2-2"></path></svg>"##;

/// Slashed eye icon for hiding password inputs.
pub const AUTH_EYE_HIDE_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" aria-hidden="true" role="img" width="18" height="18" viewBox="0 0 24 24"><path fill="currentColor" d="M8.073 12.194L4.212 8.333c-1.52 1.657-2.096 3.317-2.106 3.351L2 12l.105.316C2.127 12.383 4.421 19 12.054 19c.929 0 1.775-.102 2.552-.273l-2.746-2.746a3.987 3.987 0 0 1-3.787-3.787M12.054 5c-1.855 0-3.375.404-4.642.998L3.707 2.293L2.293 3.707l18 18l1.414-1.414l-3.298-3.298c2.638-1.953 3.579-4.637 3.593-4.679l.105-.316l-.105-.316C21.98 11.617 19.687 5 12.054 5m1.906 7.546c.187-.677.028-1.439-.492-1.96s-1.283-.679-1.96-.492L10 8.586A3.96 3.96 0 0 1 12.054 8c2.206 0 4 1.794 4 4a3.94 3.94 0 0 1-.587 2.053z"></path></svg>"##;
