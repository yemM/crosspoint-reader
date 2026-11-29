#include "WriterBrowserActivity.h"

#include <BlePageTurner.h>
#include <FsHelpers.h>
#include <HalStorage.h>
#include <I18n.h>
#include <Logging.h>
#include <Memory.h>
#include <strings.h>

#include <algorithm>
#include <cstring>
#include <string_view>

#include "WriterActivity.h"
#include "activities/util/KeyboardEntryActivity.h"
#include "components/UITheme.h"
#include "components/UiAppHelpers.h"

namespace fui = freeink::ui;

namespace {
constexpr char ROOT_FOLDER[] = "/Ecriture";
constexpr size_t MAX_ENTRIES = 300;
constexpr size_t MAX_TITLE_CHARS = 64;
constexpr char TMP_SUFFIX[] = ".tmp";
constexpr size_t TMP_SUFFIX_LEN = sizeof(TMP_SUFFIX) - 1;
// While keys come in, or within this long of the last one, the device stays awake.
constexpr uint32_t KEYS_AWAKE_MS = 5000;

bool isDocumentName(const std::string_view name) {
  return FsHelpers::hasMarkdownExtension(name) || FsHelpers::hasTxtExtension(name);
}
}  // namespace

WriterBrowserActivity::WriterBrowserActivity(GfxRenderer& renderer, MappedInputManager& mappedInput)
    : UiListActivity("WriterBrowser", renderer, mappedInput), folder(ROOT_FOLDER) {}

void WriterBrowserActivity::onEnter() {
  UiListActivity::onEnter();
  if (!Storage.ensureDirectoryExists(ROOT_FOLDER)) LOG_ERR("WRT", "Could not create %s", ROOT_FOLDER);
  reload();
}

void WriterBrowserActivity::onExit() {
  UiListActivity::onExit();
  rows.clear();
  entries.clear();
}

bool WriterBrowserActivity::preventAutoSleep() { return lastKeyMs != 0 && millis() - lastKeyMs < KEYS_AWAKE_MS; }

const char* WriterBrowserActivity::headerTitle() const {
  if (folder == ROOT_FOLDER) return tr(STR_WRITER);
  return folder.c_str() + folder.find_last_of('/') + 1;
}

void WriterBrowserActivity::reload() {
  std::vector<Entry> found;
  found.reserve(32);
  std::vector<std::string> orphans;
  HalFile dir = Storage.open(folder.c_str());
  if (dir && dir.isDirectory()) {
    char name[256];
    for (HalFile file = dir.openNextFile(); file && found.size() < MAX_ENTRIES; file = dir.openNextFile()) {
      file.getName(name, sizeof(name));
      if (name[0] == '.') continue;
      const bool isFolder = file.isDirectory();
      const std::string_view view(name);
      if (!isFolder && view.size() > TMP_SUFFIX_LEN && view.ends_with(TMP_SUFFIX) &&
          isDocumentName(view.substr(0, view.size() - TMP_SUFFIX_LEN))) {
        orphans.emplace_back(view.substr(0, view.size() - TMP_SUFFIX_LEN));
        continue;
      }
      if (!isFolder && !isDocumentName(view)) continue;
      found.push_back(Entry{name, isFolder});
    }
    dir.close();
  } else {
    LOG_ERR("WRT", "Could not list %s", folder.c_str());
  }
  // A save cut between removing the old file and renaming its temp copy leaves only "X.md.tmp".
  for (const std::string& name : orphans) {
    const std::string target = folder + "/" + name;
    if (Storage.exists(target.c_str())) continue;
    if (Storage.rename((target + TMP_SUFFIX).c_str(), target.c_str())) {
      LOG_INF("WRT", "Recovered %s from its temp copy", target.c_str());
      found.push_back(Entry{name, false});
    }
  }
  std::sort(found.begin(), found.end(), [](const Entry& a, const Entry& b) {
    if (a.folder != b.folder) return a.folder;
    return strcasecmp(a.name.c_str(), b.name.c_str()) < 0;
  });

  RenderLock lock(*this);
  entries = std::move(found);
  rows.clear();
  rows.reserve(entries.size() + 1);
  fui::ListItem create;
  create.label = tr(STR_WRITER_NEW_DOCUMENT);
  create.bold = true;
  if (createFailed) create.value = tr(STR_WRITER_CREATE_FAILED);
  rows.push_back(create);
  for (size_t i = 0; i < entries.size(); ++i) {
    fui::ListItem item;
    item.label = entries[i].name.c_str();
    item.icon = listIconFor(entries[i].folder ? Folder : Text);
    item.actionValue = static_cast<int16_t>(i + 1);
    rows.push_back(item);
  }
  nav.selected = std::min(nav.selected.load(), static_cast<int>(rows.size()) - 1);
  requestUpdate();
}

void WriterBrowserActivity::activateIndex(const int index) {
  app.clearTapFlash();
  if (index == 0) {
    auto keyboard = makeUniqueNoThrow<KeyboardEntryActivity>(renderer, mappedInput, tr(STR_WRITER_DOCUMENT_TITLE), "",
                                                             MAX_TITLE_CHARS, InputType::Text);
    if (!keyboard) {
      LOG_ERR("WRT", "OOM: title keyboard");
      return;
    }
    startActivityForResult(std::move(keyboard), [this](const ActivityResult& result) {
      if (!result.isCancelled) createDocument(std::get<KeyboardResult>(result.data).text);
    });
    return;
  }
  if (index < 1 || index > static_cast<int>(entries.size())) return;
  const Entry& entry = entries[index - 1];
  const std::string path = folder + "/" + entry.name;
  if (entry.folder) {
    folder = path;
    nav.selected = 0;
    reload();
  } else {
    openDocument(path);
  }
}

void WriterBrowserActivity::onBackButton() {
  if (folder == ROOT_FOLDER) {
    onGoHome();
    return;
  }
  const std::string left = folder.substr(folder.find_last_of('/') + 1);
  folder.erase(folder.find_last_of('/'));
  reload();
  // Back on the folder just left.
  for (size_t i = 0; i < entries.size(); ++i) {
    if (entries[i].folder && entries[i].name == left) moveSelectionTo(static_cast<int>(i + 1));
  }
}

bool WriterBrowserActivity::handleCustomInput() {
  bleturner::KeyboardKey key;
  while (bleturner::popKeyboardKey(key)) {
    lastKeyMs = millis();
    const KeyAction action = keyLayout.decode(key.usage, key.mods);
    const int selected = nav.selected.load();
    switch (action.key) {
      case EditKey::Up:
        moveSelectionTo(std::max(0, selected - 1));
        break;
      case EditKey::Down:
        moveSelectionTo(std::min(listCount() - 1, selected + 1));
        break;
      case EditKey::Enter:
        activateIndex(selected);
        return true;
      case EditKey::Escape:
        onBackButton();
        return true;
      default:
        break;
    }
  }
  return false;
}

void WriterBrowserActivity::createDocument(const std::string& title) {
  // FAT forbids these characters in names.
  std::string base;
  base.reserve(title.size());
  for (const char c : title) base += strchr("\\/:*?\"<>|", c) != nullptr ? '-' : c;
  // Leading dots would hide the file from the list.
  const size_t first = base.find_first_not_of(" .");
  if (first == std::string::npos) return;
  base = base.substr(first, base.find_last_not_of(' ') - first + 1);

  std::string path = folder + "/" + base + ".md";
  for (int copy = 2; Storage.exists(path.c_str()) && copy < 100; ++copy) {
    path = folder + "/" + base + " " + std::to_string(copy) + ".md";
  }
  // Opening for write truncates: never do it on an existing document.
  HalFile file;
  createFailed = Storage.exists(path.c_str()) || !Storage.openFileForWrite("WRT", path, file) || !file.close();
  if (createFailed) {
    LOG_ERR("WRT", "Could not create %s", path.c_str());
    reload();
    return;
  }
  reload();
  openDocument(path);
}

void WriterBrowserActivity::openDocument(const std::string& path) {
  auto writer = makeUniqueNoThrow<WriterActivity>(renderer, mappedInput, path, keyLayout);
  if (!writer) {
    LOG_ERR("WRT", "OOM: writer for %s", path.c_str());
    return;
  }
  startActivityForResult(std::move(writer), [this](const ActivityResult&) { reload(); });
}

void WriterBrowserActivity::buildScreen(UiScreen& screen) {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const Rect safe = UITheme::getInstance().getScreenSafeArea(renderer, true, false);
  screen.setContentMarginFromScreen(fui::Insets{
      static_cast<int16_t>(safe.y + metrics.topPadding + metrics.headerHeight),
      static_cast<int16_t>(renderer.getScreenWidth() - (safe.x + safe.width)),
      static_cast<int16_t>(renderer.getScreenHeight() - (safe.y + safe.height)), static_cast<int16_t>(safe.x)});
  screen.spacer(static_cast<int16_t>(metrics.verticalSpacing));

  fui::ListProps props;
  props.items = rows.data();
  props.count = static_cast<uint16_t>(rows.size());
  props.action = ACTION_ROW;
  props.inputMask = fui::InputTouch;
  syncListViewport(screen, props);
  screen.list(props);
}
