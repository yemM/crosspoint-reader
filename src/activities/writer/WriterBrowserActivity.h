#pragma once

#include <KeyLayout.h>

#include <string>
#include <vector>

#include "activities/UiListActivity.h"

// The writer's document list: folders and .md/.txt files under /Ecriture, plus a row that creates
// a document.
class WriterBrowserActivity final : public UiListActivity {
 public:
  WriterBrowserActivity(GfxRenderer& renderer, MappedInputManager& mappedInput);

  void onEnter() override;
  void onExit() override;
  // The keyboard links while a document is picked, and its arrows and Enter drive the list.
  bool acceptsKeyboardInput() const override { return true; }
  bool preventAutoSleep() override;

 private:
  struct Entry {
    std::string name;
    bool folder;
  };

  int listCount() const override { return static_cast<int>(rows.size()); }
  void buildScreen(UiScreen& screen) override;
  void activateIndex(int index) override;
  void onBackButton() override;
  bool handleCustomInput() override;
  const char* headerTitle() const override;

  // Reads the current folder; takes the render lock while it replaces the rows.
  void reload();
  void createDocument(const std::string& title);
  void openDocument(const std::string& path);

  // Shared with the editor it opens.
  KeyLayout keyLayout;
  std::string folder;
  uint32_t lastKeyMs = 0;
  bool createFailed = false;
  std::vector<Entry> entries;
  // Row 0 creates a document; row i + 1 is entries[i]. Labels point into entries.
  std::vector<freeink::ui::ListItem> rows;
};
