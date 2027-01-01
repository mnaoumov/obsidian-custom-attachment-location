// Terms follow Obsidian's own Chinese interface (`i18n/zh.txt` in its `.asar`): a vault is 仓库.
// A git repository is `git 仓库`, so the two are never mixed up.
export const zh = {
  attachmentCollector: {
    confirm: '是否要递归收集以下文件夹中所有笔记的附件？\n{{folders}}\n此操作无法撤销。',
    plan: {
      conflict: {
        destinationTaken: '{{target}} 已被其他文件占用，因此 {{attachment}} 会加上重名后缀。',
        sameDestination: '{{attachment}} 和 {{otherAttachment}} 都计划移到 {{target}}，后一个会加上重名后缀。'
      },
      conflictsHeading: '冲突：{{count}} 项',
      kind: {
        copy: '复制',
        merge: '合并到相同文件',
        move: '移动',
        rename: '重命名',
        shared: '被多个笔记引用，执行计划时询问',
        skip: '跳过'
      },
      moreEntries: '还有 {{count}} 项未显示。',
      noChanges: '没有附件需要移动、重命名或复制。',
      ownerNote: '收集到 {{note}}，它是优先级最高的笔记',
      planningNotice: '正在计划收集 {{count}} 篇笔记的附件…',
      previewNote: '这是预览。真正执行收集时会重新判断每个附件，因此期间被其他插件或同步改动过的文件可能落到别处。',
      skipReason: {
        excluded: '已从收集中排除',
        rawPath: '通过原始路径引用',
        shared: '被多个笔记引用',
        unitFolderShared: '其附件单元文件夹被多个笔记引用'
      },
      summary: '计划：移动 {{moveCount}} 项，重命名 {{renameCount}} 项，复制 {{copyCount}} 项，合并 {{mergeCount}} 项，待询问 {{sharedCount}} 项，已就位 {{keepCount}} 项，跳过 {{skipCount}} 项。',
      title: '附件收集计划'
    },
    progressBar: {
      message: '正在收集附件 {{iterationString}} - \'{{noteFilePath}}\'。',
      title: '正在收集附件...'
    }
  },
  buttons: {
    applyPlan: '执行计划',
    copy: '复制',
    copyAll: '全部复制',
    create: '创建',
    move: '移动',
    previewAttachmentFile: '预览附件文件',
    select: '选择',
    skip: '跳过'
  },
  collectAttachmentUsedByMultipleNotesModal: {
    content: '附件 {{attachment}} 被多个笔记引用。',
    heading: '正在收集被多个笔记使用的附件',
    noPriorityWinnerReason: {
      EmptyList: '未移动，因为 {{settingName}} 设置为空，没有依据判断这些笔记中哪一个拥有它。',
      NoMatch: '未移动，因为这些笔记均不匹配 {{settingName}} 设置中的任何条目。',
      Tie: '未移动，因为这些笔记中有多个与 {{settingName}} 设置匹配程度相同，无法确定唯一的所有者。'
    },
    shouldUseSameActionForOtherProblematicAttachmentsToggle: '是否对其他有问题的附件使用相同操作'
  },
  commands: {
    collectAttachmentsCurrentFolder: '收集当前文件夹中的附件',
    collectAttachmentsCurrentNote: '收集当前笔记中的附件',
    collectAttachmentsEntireVault: '收集整个仓库中的附件',
    copyOriginalFileName: '复制原始文件名',
    deleteUnusedAttachmentsCurrentNote: '删除当前笔记中未使用的附件',
    deleteUnusedAttachmentsEntireVault: '删除整个仓库中未使用的附件',
    goToAttachmentFolder: '前往附件文件夹',
    goToOwningNote: '前往所属笔记',
    moveAttachmentToProperFolder: '将附件移动到合适的位置',
    pruneOriginalAttachmentNames: '清理原始附件名称',
    rememberCurrentNameAsOriginal: '将当前名称记为原始名称',
    renameAttachmentsCurrentNote: '重命名当前笔记中的附件',
    showOriginalAttachmentNames: '显示原始附件名称'
  },
  coreFilesSettingTab: {
    controlledByPlugin: '由 {{pluginName}} 控制，此处保存的值不会生效。若要恢复由本设置决定，请在该插件中打开「跟随 Obsidian 的附件位置」。',
    openPluginSettings: '打开'
  },
  deleteUnusedAttachments: {
    confirm: {
      andMore: '…以及另外 {{count}} 项。',
      attachments: '以下未使用的附件将被移到回收站：',
      cannotBeUndone: '此操作无法撤销。',
      count: '{{count}} 个附件将被移到回收站。',
      unitFolderCount: '{{count}} 个附件单元文件夹将连同其中所有内容一起被移到回收站。',
      unitFolders: '以下附件单元文件夹之外没有任何东西引用其中的内容，因此每个文件夹都会被整体移到回收站：'
    },
    orphanProgressBar: {
      message: '正在扫描没有笔记归属的附件 {{iterationString}} - \'{{attachmentFilePath}}\'。',
      title: '正在扫描没有笔记归属的附件…'
    },
    progressBar: {
      message: '正在扫描未使用的附件 {{iterationString}} - \'{{noteFilePath}}\'。',
      title: '正在扫描未使用的附件…'
    }
  },
  goToAttachmentFolder: {
    doesNotExist: '附件文件夹 {{folder}} 还不存在。'
  },
  goToOwningNote: {
    noPriorityWinnerReason: {
      EmptyList: '{{settingName}} 设置为空，没有依据判断这些笔记中哪一个拥有它。',
      NoMatch: '这些笔记均不匹配 {{settingName}} 设置中的任何条目。',
      Tie: '这些笔记中有多个与 {{settingName}} 设置匹配程度相同，无法确定唯一的所有者。'
    },
    selectPlaceholder: '哪篇笔记拥有 \'{{attachmentPath}}\'？'
  },
  links: {
    documentation: '文档',
    tokens: '令牌'
  },
  menuItems: {
    collectAttachmentsInFile: '在文件中收集附件',
    collectAttachmentsInFiles: '在多个文件中收集附件',
    deleteUnusedAttachmentsInFile: '删除该文件中未使用的附件',
    deleteUnusedAttachmentsInFiles: '删除这些文件中未使用的附件',
    goToAttachmentFolder: '前往附件文件夹',
    goToOwningNote: '前往所属笔记',
    rememberCurrentNameAsOriginal: '将当前名称记为原始名称',
    rememberCurrentNamesAsOriginals: '将当前名称记为原始名称',
    renameAttachmentsInFile: '重命名该文件中的附件',
    showOriginalFileName: '显示原始文件名'
  },
  moveAttachmentToProperFolder: {
    progressBar: {
      message: '正在将附件移动到合适的位置 {{iterationString}} - \'{{attachmentFilePath}}\'。',
      title: '正在将附件移动到合适的位置…'
    },
    unusedAttachment: '附件 {{attachmentPath}} 没有被任何笔记使用，不会移动。'
  },
  moveAttachmentToProperFolderUsedByMultipleNotesModal: {
    content: '附件 {{attachment}} 被多个笔记引用。\n选择要复制到哪些笔记。',
    heading: '正在收集被多个笔记使用的附件',
    shouldUseSameActionForOtherProblematicAttachmentsToggle: '是否对其他有问题的附件使用相同操作'
  },
  notice: {
    attachmentFileNameShortened: 'The attachment file name was too long for the file system, so it was shortened to \'{{fileName}}\'. To choose how a long name is shortened, use the `trim` format option in your file name template.',
    attachmentFolderDependsOnAttachment: '\'{{notePath}}\' 的附件文件夹取决于正在保存的附件本身，因此没有唯一可跳转的文件夹。',
    attachmentReferencedByHigherPriorityNotes: '附件 {{attachment}} 也被优先级更高的笔记引用：',
    attachmentReferencedByRawPath: '跳过收集附件 \'{{attachmentPath}}\'，因为 \'{{noteFilePath}}\' 以原始路径引用了它。',
    attachmentUnitFolderUsedByMultipleNotes: '跳过收集附件 \'{{attachmentPath}}\'，因为它的附件单元文件夹 \'{{unitFolderPath}}\' 被多个笔记引用。',
    collectingAttachments: '正在为 \'{{noteFilePath}}\' 收集附件',
    collectingAttachmentsCancelled: '附件收集已取消。详情请查看控制台。',
    couldNotResolveTemplatePath: '无法解析模板路径 \'{{template}}\'，详情请查看控制台。',
    fileExplorerDisabled: '无法定位 \'{{path}}\'，因为核心插件「文件浏览器」已关闭。',
    generatedAttachmentFileNameIsInvalid: '生成的附件文件名 \'{{path}}\' 无效。\n{{validationMessage}}\n请检查 {{settingName}} 设置。',
    noOwningNote: '没有笔记引用附件 \'{{attachmentPath}}\'。',
    notePathIsIgnored: '笔记路径已被忽略',
    nothingToCollect: {
      emptyFileNameTemplate: '收集的附件设置为重命名，但 {{settingName}} 为空，会保留每个附件的当前名称，因此收集没有可改动的内容。',
      message: '\'{{noteFilePath}}\' 中没有可收集的内容：它能移动的附件都已经在目标文件夹里了。'
    },
    noUnusedAttachments: '没有找到未使用的附件。',
    sidecarBaseMissing: '保留附属文件 \'{{path}}\' 不变：它的主文件缺失或存在歧义。',
    sidecarDestinationExists: '无法移动附件组：附属文件目标 \'{{path}}\' 已存在。'
  },
  obsidianLib: {
    asyncWithNotice: {
      operation: '操作',
      runningTime: '已运行 {{duration}} 毫秒…',
      terminateOperation: '你可以点击下方按钮终止操作，但请注意这可能会让仓库处于不一致的状态。',
      timedOut: '操作在 {{duration, number}} 毫秒后超时。'
    },
    bugReport: {
      clipboardCopied: '错误报告太长，无法放进链接，因此已复制到你的剪贴板。请把它粘贴到即将打开的窗体的「Environment」（环境）字段中。',
      continue: '继续',
      copyManuallyMessage: '错误报告太长，无法放进链接，也无法复制到剪贴板。请复制下面的文本，然后粘贴到即将打开的窗体的「Environment」（环境）字段中。',
      copyManuallyTitle: '复制错误报告',
      openIssueForm: '打开问题表单',
      potentiallyPrivate: '可能包含私人数据，例如文件名、笔记或密钥。除非你打开开关，否则不会包含。',
      previewHeading: '下面这段文字会被原样填入问题表单。在你于 GitHub 上提交表单之前，什么都不会发送。',
      reviewMessage: '选择要包含在错误报告中的诊断信息。日志和设置可能包含私人数据，例如文件名、笔记内容、令牌或密码：继续之前请先检查预览。',
      reviewTitle: '检查错误报告'
    },
    bulkOperation: {
      noOperations: '在仓库的 git 仓库中没有找到本插件的批量操作。',
      notActive: '批量操作提交已关闭，或者仓库不在 git 仓库中。',
      recoveredInterrupted: '有批量操作被中断。它的改动已作为 {{operationId}}（中断）提交。',
      resumedAfterRecovery: '{{recoveredOperationId}} 运行期间锁失效了，因此它此前的改动已作为 {{recoveredOperationId}}（中断）提交，其余改动作为 {{operationId}} 提交。要撤销整个操作，需要同时回滚这两次提交。',
      revertConflict: '回滚 {{operationId}} 时遇到冲突而停止，仓库的 git 仓库停在回滚中途：解决冲突后运行 git revert --continue，或运行 git revert --abort 放弃。',
      reverted: '已回滚 {{operationId}}。',
      revertFailed: '回滚 {{operationId}} 失败：{{error}}',
      selectOperation: '选择要撤销的批量操作'
    },
    buttons: {
      cancel: '取消',
      ok: '确定',
      undo: '撤销'
    },
    callout: {
      loadContent: '为标注加载内容'
    },
    codeBlockBuilder: {
      copied: '代码块已复制到剪贴板。',
      copy: '复制代码块',
      copyFailed: '无法把代码块复制到剪贴板。',
      insert: '插入到笔记中',
      insertUnavailable: '请在编辑器中打开一篇笔记以插入代码块。',
      invalidValue: '该值与预期的模式不匹配。',
      output: '输出',
      reset: '重置为 {{value}}',
      rootFolder: '（仓库根目录）',
      title: '代码块构建器'
    },
    commandSwitches: {
      allCommandsDescription: '「在菜单中全部隐藏」会把下面每个命令都从右键菜单中移除。「在命令面板中全部隐藏」会把下面每个命令都从命令面板中移除，并停用它们的快捷键。「重置」会重新显示所有命令，并把子菜单设置恢复为默认值。',
      allCommandsName: '所有命令',
      commandDescription: '右键菜单是否提供该命令。此开关不影响命令面板和快捷键。',
      communityPaletteHeading: '命令面板中的社区命令',
      heading: '命令与菜单',
      hideAll: '在菜单中全部隐藏',
      hideAllInPalette: '在命令面板中全部隐藏',
      paletteCommandDescription: '在命令面板中显示。隐藏时，该命令的快捷键不起作用；重新显示后即可恢复使用。',
      paletteHeading: '命令面板中的命令',
      reset: '重置',
      submenuDescription: '本插件添加到右键菜单（编辑器菜单、页边距菜单，以及文件和文件夹菜单）的命令，是否归到同一个条目下、作为子菜单打开。关闭后，每个命令都直接列在菜单中。',
      submenuName: '将命令归入子菜单'
    },
    dataview: {
      itemsPerPage: '每页项数:',
      jumpToPage: '跳转至页数:',
      pageHeader: '第 {{pageNumber, number}} / {{totalPages, number}} 页，共 {{totalItems, number}} 项'
    },
    hotkey: {
      clear: '清除快捷键',
      notSet: '未设置',
      pressHotkey: '请按下快捷键…'
    },
    list: {
      add: '添加',
      empty: '无项目',
      moveDown: '下移',
      moveUp: '上移',
      remove: '移除'
    },
    menu: {
      copy: '复制'
    },
    metadataCache: {
      getBacklinksForFilePath: '获取 {{filePath}} 的反向链接'
    },
    notices: {
      attachmentIsStillUsed: '附件 {{attachmentPath}} 仍然被其他笔记使用。它不会被删除。',
      attachmentRescued: '附件 {{attachmentPath}} 仍被其他笔记使用，已移动到 {{newAttachmentPath}}。',
      closeAriaLabel: '关闭',
      dataFileUnparseable: '设置文件 {{path}} 不是有效的 JSON，因此无法加载其中的设置。该文件未被改动。',
      dataFileUnparseableCopyKept: '设置文件 {{path}} 不是有效的 JSON，因此无法加载其中的设置。该文件未被改动，并在本设备上保留了一份副本。',
      failedToOpenUrl: '无法打开 {{url}}',
      pluginLoadPaused: '等待本插件上一次卸载完成，加载已暂停。请稍候…',
      pluginLoadPauseTimedOut: '本插件上一次卸载没有及时完成，因此仍然开始加载了。',
      undoFailed: '撤销失败：{{message}}',
      undone: '已撤销。',
      unhandledError: '未处理的错误发生。请检查控制台以获取更多信息。'
    },
    pathSettings: {
      invalidGlob: '无效的通配符模式：{{glob}}（{{reason}}）',
      invalidRegularExpression: '无效的正则表达式：{{regExp}}（{{reason}}）',
      trailingEscape: '它以一个未转义的反斜杠结尾',
      unclosedCharacterClass: '字符类 [ 没有用 ] 闭合'
    },
    pluginConflict: {
      blockedNotice: '{{conflictingPluginName}} 启用期间，{{pluginName}} 不会工作。请更新或禁用前者以继续。',
      conflictAppearedNotice: '{{conflictingPluginName}} 现已启用，因此 {{pluginName}} 停止了工作。更新或禁用前者以恢复。',
      disable: '禁用 {{conflictingPluginName}}',
      settingsHeading: '冲突的插件',
      warningNotice: '{{pluginName}} 与 {{conflictingPluginName}} 功能重叠，且都在运行。'
    },
    pluginDependency: {
      alreadyUpToDate: '{{dependencyPluginName}} 已是最新版本，而 {{pluginName}} 需要的是一个尚未发布的版本。',
      blockedNotice: '在 {{dependencyPluginName}} 安装并启用之前，{{pluginName}} 不会工作。',
      dependencyLostNotice: '{{dependencyPluginName}} 已不可用，因此 {{pluginName}} 停止了工作。恢复它即可继续。',
      noReadableApiNotice: '{{dependencyPluginName}} 已启用，但没有发布 {{pluginName}} 能读取的 API，因此 {{pluginName}} 不会工作。请更新 {{dependencyPluginName}} 以恢复。',
      openDependencySettings: '打开 {{dependencyPluginName}} 设置',
      settingsHeading: '缺少必需的插件',
      update: '更新 {{dependencyPluginName}}',
      updated: '{{dependencyPluginName}} 已更新。',
      updateFailed: '更新 {{dependencyPluginName}} 失败，详情请查看控制台。',
      versionMismatchNotice: '{{pluginName}} 需要 API 版本符合 {{apiVersionRange}} 的 {{dependencyPluginName}}，而已安装的版本是 {{installedVersion}}。请更新它以恢复。'
    },
    pluginRequirement: {
      enable: '启用 {{requiredPluginName}}',
      enableFailed: '启用 {{requiredPluginName}} 失败，详情请查看控制台。',
      invalidVersionNotice: '{{pluginName}} 需要 {{requiredPluginName}} {{minPluginVersion}} 或更高版本，但无法读取已安装的版本。请更新 {{requiredPluginName}}。',
      notEnabledNotice: '{{pluginName}} 需要 {{requiredPluginName}}，它已安装但未启用。',
      notInstalledNotice: '{{pluginName}} 需要 {{requiredPluginName}}，它尚未安装。',
      notLoadedNotice: '{{pluginName}} 需要 {{requiredPluginName}}，它已启用但未能加载。请重新启用它，或查看控制台中的错误信息。',
      openCommunityPlugins: '打开社区插件',
      outdatedNotice: '{{pluginName}} 需要 {{requiredPluginName}} {{minPluginVersion}} 或更高版本。请更新 {{requiredPluginName}}。',
      shapeMismatchNotice: '{{requiredPluginName}} 正在运行，但形式不是 {{pluginName}} 能用的。请更新 {{requiredPluginName}}。'
    },
    pluginSuggestion: {
      enable: '启用',
      install: '安装并启用',
      installed: '{{pluginName}} 已安装并启用。',
      installFailed: '安装 {{pluginName}} 失败，详情请查看控制台。',
      notNow: '暂不'
    },
    prompt: {
      hideValue: '隐藏该值',
      showValue: '显示该值'
    },
    queue: {
      flushQueue: '清空队列'
    },
    releaseAsset: {
      consentMessage: '{{fileName}}（{{size}}）将从 {{host}} 下载并保存在本设备上，因此只会下载一次。',
      consentMessageUnknownSize: '{{fileName}} 将从 {{host}} 下载并保存在本设备上，因此只会下载一次。',
      consentTitle: '下载 {{fileName}}？',
      download: '下载'
    },
    releaseNotes: {
      title: '{{pluginName}} 更新日志'
    },
    renameDeleteHandler: {
      handleDelete: '处理删除：{{filePath}}',
      handleOrphanedRenames: '处理孤立的改名记录',
      handleRename: '处理重命名：{{oldPath}} -> {{newPath}}',
      updatedLinks: '已更新 {{filesCount, number}} 个文件中的 {{linksCount, number}} 个链接。'
    },
    resourceLock: {
      lockedByTooltip: '锁定者',
      lockedNoteTooltip: '操作进行期间，该笔记处于锁定状态。',
      unlockConfirmMessage: '这会取消当前持有该笔记锁定的操作，可能让仓库处于不一致的状态。该笔记的锁定者是：',
      unlockConfirmTitle: '解锁笔记？',
      unlockMenuItem: '解锁'
    },
    settingsManagement: {
      copyManuallyMessage: '无法把设置复制到剪贴板。请复制下面的文本。',
      copyManuallyTitle: '复制设置',
      description: '把所有设置重置为默认值，或以 JSON 形式把设置复制到剪贴板并在本设备或其他设备上导入。重置或导入之前，正在使用的设置会作为恢复副本保留在本设备上。',
      export: '导出到剪贴板',
      exported: '设置已复制到剪贴板。',
      import: '从剪贴板导入',
      importConfirmMessage: '用剪贴板中的设置替换全部设置？剪贴板中没有的设置会被重置为默认值。',
      importConfirmTitle: '导入设置？',
      imported: '设置已导入。',
      importedInvalid: '导入的这些设置无效，在你修正之前将使用它们的默认值：{{propertyNames}}',
      importedUnknown: '导入的这些键不对应任何设置，已被忽略：{{propertyNames}}',
      importFailed: '设置未导入：{{message}}',
      importPasteTitle: '粘贴设置 JSON',
      name: '管理设置',
      recoveryCopies: '恢复副本（{{count}}）',
      recoveryCopiesMessage: '这些设置文件副本是在可能丢失其内容之前保留在本设备上的。可以恢复其中一份，或复制损坏副本的文本手动修复。',
      recoveryCopiesTitle: '本设备上的恢复副本',
      recoveryCopyCopyManuallyMessage: '无法把文本复制到剪贴板。请在下方复制、修复，然后用「从剪贴板导入」按钮导入。',
      recoveryCopyCopyManuallyTitle: '复制恢复副本',
      recoveryCopyCopyText: '复制文本',
      recoveryCopyHeading: '{{date}}：{{reason}}',
      recoveryCopyReasonInvalidJson: '文件已损坏，无法读取',
      recoveryCopyReasonLossyRewrite: '在设置被替换或重写之前保留',
      recoveryCopyRestore: '恢复',
      recoveryCopyRestoreConfirmMessage: '用 {{date}} 保留的副本替换正在使用的设置？正在使用的设置会先作为恢复副本保留。',
      recoveryCopyRestoreConfirmTitle: '恢复这份副本？',
      recoveryCopyRestored: '恢复副本已还原。',
      recoveryCopyRestoreFailed: '恢复副本未能还原：{{message}}',
      recoveryCopyTextCopied: '恢复副本的文本已复制到剪贴板。修复后用「从剪贴板导入」按钮导入。',
      reset: '重置为默认值',
      resetConfirmMessage: '把所有设置重置为默认值？',
      resetConfirmTitle: '重置设置？',
      resetDone: '设置已重置为默认值。'
    },
    validation: {
      controlCharacter: '{{name}} 包含控制字符。',
      emptyName: '名称为空。',
      trailingCharacters: '{{name}} 以点或空格结尾，Windows 会把它去掉。',
      unsafeCharacters: '{{name}} 包含不允许的字符：{{characters}}',
      windowsReservedName: '{{name}} 是 Windows 保留的设备名，因此该文件在 Windows 上无法存在。'
    },
    vault: {
      processFile: '处理文件 {{filePath}}'
    }
  },
  originalAttachmentNames: {
    forgotAllNotice: '已忘记 {{count}} 个原始附件名称。',
    originalFileNameModal: {
      close: '关闭',
      copiedNotice: '已复制原始文件名：{{name}}',
      copy: '复制原始文件名',
      copyFailed: '无法将原始文件名复制到剪贴板。请在文本框中选中它并手动复制。',
      description: '附件 {{path}} 是以这个名称到达的：',
      title: '原始文件名'
    },
    prunedNotice: '已移除 {{count}} 个对应文件已不存在的原始附件名称。',
    pruneModal: {
      forgetAll: '全部忘记',
      forgetAllConfirm: {
        message: '全部 {{count}} 个已记住的原始附件名称都会被忘记。之后模板再次读取 {{token}} 时，会回退到各附件的当前名称并给出警告。',
        title: '忘记全部原始附件名称？'
      },
      noStale: '所有已记住的名称都还对应着存在的文件，没有可清理的内容。',
      prune: '清理',
      staleCount: '{{count}} 个已记住的名称对应的路径已不存在，将被移除：',
      title: '清理原始附件名称'
    },
    rememberedNotice: '已将 {{count}} 个附件的当前名称记为原始名称。',
    showModal: {
      copiedNotice: '已将 {{count}} 条记录复制为 CSV。',
      copyAsCsv: '复制为 CSV',
      edit: '编辑',
      empty: '还没有记住任何原始附件名称。',
      filterPlaceholder: '按路径或名称筛选',
      forget: '忘记',
      forgetSelected: '忘记所选',
      missingBadge: '缺失',
      missingTooltip: '此路径上已不存在任何文件。',
      noMatches: '没有记录匹配该筛选条件。',
      save: '保存',
      title: '原始附件名称',
      totals: '共 {{count}} 条记录，其中 {{missingCount}} 条缺失。',
      useCurrentName: '使用当前名称',
      useCurrentNameForSelected: '对所选使用当前名称'
    },
    storage: {
      advice: {
        enabledWithoutObsidianSync: '本设备已设置为通过 Obsidian Sync 同步原始名称，但此处的 Obsidian Sync 没有连接到远程仓库，所以其他设备收不到任何内容。请在设置 → 同步中重新连接；如果你已不再使用 Obsidian Sync，就在本设备上关闭同步。',
        notNeeded: 'Obsidian Sync 已连接，但目前没有任何模板读取 {{originalAttachmentFileName}}，所以其他设备暂时用不到这些名称。等有模板用到它时再设置 Obsidian Sync。',
        obsidianSyncNotConnected: '本设备的 Obsidian Sync 没有连接到远程仓库，因此原始名称只留在本设备，也不会创建任何文件夹。只有当其他工具（Git、Syncthing、iCloud、WebDAV 客户端）会把本仓库带到你的其他设备，并且有模板读取 {{originalAttachmentFileName}} 时，才需要设置外部同步。',
        recommended: '推荐：本仓库使用 Obsidian Sync，并且有模板读取 {{originalAttachmentFileName}}。不同步的话，其他设备只能根据附件当时的名称推算。请选择「设置 Obsidian Sync」。'
      },
      applied: '原始名称存储已更新，所有已有历史都保留了下来。',
      apply: '应用文件夹',
      completeSetupBeforeRelocating: '在更改历史位置之前，请先在本设备上完成同步设置。',
      description: '原始名称保存在本设备上。仅当其他设备使用本仓库、并且有模板读取 {{originalAttachmentFileName}} 时才需要同步，每台设备各自选择加入。已有设备历史在明确同意改用 JSON 之前，仍沿用旧的 Markdown 同步方式。切换之前请先更新所有设备。',
      destinationInsideHistory: '目标文件夹 {{folder}} 就在历史文件夹内部，请选择它之外的文件夹。',
      destinationOccupied: '{{folder}} 中已有一份独立的原始名称历史，因此这份无法移入。请先确认要保留哪份历史，再移动或删除那个文件夹。',
      disable: '在本设备上关闭同步',
      enableBeforeRelocating: '在迁移共享历史之前，请先在本设备上启用同步。',
      enabled: '本设备已启用同步',
      errorTitle: '无法更改原始名称存储',
      externalChecklist: '请确认你的外部同步工具在所有参与的设备上都包含 JSON 文件和下方列出的全部历史位置。迁移之前，请在每台设备上更新插件并重新执行一次设置。隐藏文件夹需要你的同步工具明确支持。第一台设备可以在没有其他设备的情况下加入。',
      externalSync: '设置外部同步',
      folder: '插件数据文件夹',
      folderDescription: '相对于仓库的静态文件夹，不含令牌。先保存目标位置，再在下方应用。同步的设置永远不会自动移动正在使用的存储。应用文件夹会把历史移过去，其他设备在同步工具送达后会跟随这次移动。如果旧版本曾把历史复制到多个文件夹，应用文件夹会把它汇集到这一个并移除其余文件夹，最终只留下一个。',
      hidden: '允许隐藏的插件数据文件夹',
      hiddenDescription: '仅用于由外部管理的同步。Obsidian Sync 会排除任意隐藏文件夹，包括仓库配置文件夹中的自定义文件。',
      hiddenFolderPermission: '在使用隐藏的路径段之前，请先启用「允许隐藏的插件数据文件夹」。',
      hiddenObsidianSync: 'Obsidian Sync 无法承载这个隐藏的历史位置。请改用可见的目标位置，并包含所有保留的根目录；或选择外部同步方式。',
      invalidFolder: '请输入一个非空的、相对于仓库的文件夹，不能包含路径穿越、令牌、反斜杠或非法路径字符。',
      local: '仅本地',
      movedHistoryCannotBeFollowed: '原始名称历史已从 {{previousFolder}} 移到 {{folder}}，但它关于更早迁移的记录由旧版本写入，没有标明是从哪个文件夹离开的，因此无法跟随这次移动。本设备的同步已暂停，名称仍然保留在这里。把文件夹移回 {{previousFolder}} 即可恢复。',
      obsidianChecklist: '本设备已连接到一个 Obsidian Sync 远程仓库，其同步设置会承载这份历史。其他所有参与的设备也需要同样处理：连接同一个远程仓库，打开「同步其他所有类型」，并把历史位置排除在设置 → 同步的「排除的文件夹」之外，重启 Obsidian，更新本插件并在那里也执行一次本设置。本插件无法检查其他设备，也无法更改同步设置。任意隐藏文件夹都会被排除。第一台设备可以在没有其他设备的情况下加入。',
      obsidianSync: '设置 Obsidian Sync',
      obsidianSyncNotCarried: '本设备的 Obsidian Sync 不会承载 {{path}}。历史以 JSON 文件形式保存，因此请在设置 → 同步中打开「同步其他所有类型」，并确认该文件夹不在「排除的文件夹」中。更改同步设置后重启 Obsidian，然后重试。',
      obsidianSyncUnavailable: '本设备的 Obsidian Sync 没有连接到远程仓库。请先在设置 → 同步中连接；或者在其他工具会带着本仓库同步时设置外部同步。',
      roots: '历史位置：{{roots}}。请让这些位置全部保持同步，应用文件夹会把它们汇集到一个。',
      setupTitle: '启用原始名称同步？',
      sharedFolder: '{{folder}} 中已经有其他文件。历史会放进它的 {{subfolder}} 子文件夹，并且只会把那个子文件夹加入「排除的文件」。{{folder}} 中的其他内容不会被排除、移动或覆盖。要应用这个文件夹吗？',
      sharedFolderTitle: '使用一个已存放其他文件的文件夹？',
      title: '原始名称存储'
    },
    unknownDetails: {
      explanation: '这些附件没有已记住的原始名称：它们早于记录产生、在 Obsidian 之外被重命名过，或来自其他设备的同步。已使用它们的当前名称，并已记为原始名称。要修改某个，请运行「显示原始附件名称」。',
      title: '原始名称未知的附件'
    },
    unknownNotice: {
      details: '详情',
      message: '：{{count}} 个附件的原始名称未知，因此使用了它们的当前名称。'
    }
  },
  pluginConflict: {
    consistentAttachmentsAndLinks: {
      reason: '两个插件添加了同名的附件收集命令：收集整个仓库中的附件、收集当前文件夹中的附件、收集当前笔记中的附件，以及将附件移动到合适的位置。每个命令都会在命令面板里出现两次，请选定一个插件并使用它的命令。两个插件还都可以自动收集附件，请只在其中一个里启用：如果在本插件中为收集的附件单独设置了文件夹，两个插件会把同一个附件反复移入和移出该文件夹。'
    }
  },
  pluginDependency: {
    advancedRenameAndDeleteHandler: {
      reason: '{{pluginName}} 不再自己处理重命名和删除，改由 {{dependencyPluginName}} 负责：它在笔记移动时带着附件一起走、在笔记删除后做清理，并保存着本插件命令要读取的设置，例如跳过哪些路径。'
    }
  },
  pluginSettings: {
    attachmentRenameMode: {
      all: {
        description: '所有文件都会被重命名。',
        displayText: '全部'
      },
      none: {
        description: '文件名保持不变。',
        displayText: '无'
      },
      onlyPastedImages: {
        description: '仅对粘贴的图片进行重命名。仅当 PNG 图像内容直接从剪贴板粘贴时适用。通常用于粘贴屏幕截图。',
        displayText: '仅粘贴的图片'
      }
    },
    collectAttachmentUsedByMultipleNotesMode: {
      cancel: {
        description: '取消附件收集。',
        displayText: '取消'
      },
      copy: {
        description: '将附件复制到新位置。',
        displayText: '复制'
      },
      move: {
        description: '将附件移动到新位置。',
        displayText: '移动'
      },
      prompt: {
        description: '提示用户选择操作。',
        displayText: '提示'
      },
      skip: {
        description: '跳过附件并继续下一个。',
        displayText: '跳过'
      }
    },
    convertImagesToJpegMode: {
      allImages: {
        description: '所有图片都会转换为 JPEG。',
        displayText: '所有图片'
      },
      allImagesExceptAlreadyJpeg: {
        description: '除已经是 JPEG 的文件外，所有图片都会转换为 JPEG。',
        displayText: '除已是 JPEG 外的所有图片'
      },
      none: {
        description: '不把图片转换为 JPEG。',
        displayText: '无'
      },
      onlyPastedClipboardPngImages: {
        description: '仅把从剪贴板粘贴的 PNG 图片转换为 JPEG。',
        displayText: '仅粘贴的剪贴板 PNG 图片'
      }
    },
    defaultImageSizeDimension: {
      height: '高度',
      width: '宽度'
    },
    moveAttachmentToProperFolderUsedByMultipleNotesMode: {
      cancel: {
        description: '取消附件收集。',
        displayText: '取消'
      },
      copyAll: {
        description: '为所有笔记把附件复制到新位置。',
        displayText: '全部复制'
      },
      prompt: {
        description: '提示用户选择操作。',
        displayText: '提示'
      },
      skip: {
        description: '跳过该附件并继续下一个。',
        displayText: '跳过'
      }
    },
    orphanAttachmentScanMode: {
      entireVault: {
        description: '仓库中的每个非笔记文件都会被检查。这是范围最广的一种，也是最需要仔细阅读确认对话框的一种：你刻意保存在仓库中、没有被任何地方链接的文件，按此定义也算未使用的附件。',
        displayText: '整个仓库'
      },
      listedPaths: {
        description: '只检查下方列出的路径中的文件。',
        displayText: '列出的路径'
      },
      none: {
        description: '不做额外扫描。附件只能通过拥有它的笔记被发现，因此笔记已被删除的附件文件夹永远不会被检查到。',
        displayText: '无'
      }
    },
    renameAttachmentsCreatedByOtherPluginsMode: {
      all: {
        description: '任何插件创建的附件都会被重命名。',
        displayText: '全部'
      },
      allExceptListedPlugins: {
        description: '除下方列出的插件外，任何插件创建的附件都会被重命名。',
        displayText: '除列出的插件外全部'
      },
      none: {
        description: '其他插件创建的附件保持不动。',
        displayText: '无'
      },
      onlyListedPlugins: {
        description: '只重命名下方列出的插件创建的附件。',
        displayText: '仅列出的插件'
      }
    }
  },
  pluginSettingsManager: {
    customToken: {
      codeComment: '// 自定义令牌已被注释掉，因为它们需要更新为插件 9.0.0 版本引入的新格式。\n// 更多信息请参考文档 ({{customTokensDocumentationUrl}})。',
      deprecated: '自定义令牌的注册格式已更改。请相应更新你的令牌。更多信息请参阅{{documentation}}。'
    },
    legacyRenameAttachmentsToLowerCase: '{{setting}} 设置已弃用。请改用 {{format}} 格式。更多信息请参阅{{documentation}}。',
    markdownUrlFormat: {
      deprecated: '你为 {{setting}} 格式设置的值可能不正确。更多信息请参阅{{documentation}}。此消息不会再次显示。'
    },
    specialCharacters: '{{setting}} 设置的默认值已更改。你的设置值已更新为新的默认值。',
    validation: {
      defaultImageSizeMustBePercentageOrPixels: '默认图像大小必须为像素或百分比',
      invalidCustomTokensCode: '无效的自定义令牌代码',
      invalidRegularExpression: '无效的正则表达式 {{regExp}}',
      multipleNotesCheckExtensionMustNotBeAPath: '扩展名 {{extension}} 不能包含路径分隔符。这里要填文件扩展名（例如 af），而不是路径；路径应填在「从多笔记检查中排除的路径」里。',
      specialCharactersMustNotContainSlash: '特殊字符不能包含 /',
      specialCharactersReplacementMustNotContainInvalidFileNamePathCharacters: '特殊字符替换不能包含无效的文件名路径字符。'
    }
  },
  pluginSettingsTab: {
    attachmentOperationTemplates: {
      collect: {
        description: '「收集附件」系列命令，把每个附件移动到它所属笔记规定的位置。',
        name: '收集附件'
      },
      customized: '自定义',
      default: '默认',
      droppedFile: {
        description: '拖入笔记、画布、文件浏览器或 Base 的文件。',
        fileName: '拖入文件：文件名',
        folderPath: '拖入文件：文件夹路径',
        name: '拖入文件'
      },
      fileNameDescription: '留空则使用生成的附件文件名。是否重命名，仍由「附件重命名模式」决定。',
      folderPathDescription: '留空则使用新附件位置。此处填写的模板优先于跟随 Obsidian 的附件位置。',
      noteRename: {
        description: '附件所属的笔记被重命名或移动。',
        name: '笔记重命名或移动'
      },
      other: {
        description: '没有经过粘贴或拖入就保存的附件：由其他插件，或录音机之类的核心功能创建。',
        fileName: '其他新附件：文件名',
        folderPath: '其他新附件：文件夹路径',
        name: '其他新附件'
      },
      pastedFile: {
        description: '粘贴的非截图文件，例如在文件管理器中复制的文件。',
        fileName: '粘贴的文件：文件名',
        folderPath: '粘贴的文件：文件夹路径',
        name: '粘贴的文件'
      },
      pastedImage: {
        description: '粘贴的截图：剪贴板中的图像数据，或被视作粘贴的图片文件。',
        fileName: '粘贴的截图：文件名',
        folderPath: '粘贴的截图：文件夹路径',
        name: '粘贴的截图'
      },
      renameCommand: {
        description: '「重命名当前笔记中的附件」命令，它只就地重命名附件，不移动。',
        name: '重命名附件命令'
      },
      tokens: '查看可用的令牌'
    },
    attachmentPathPreview: {
      description: '笔记 {{note}} 中新添加的附件 {{attachment}} 将保存为：\n{{path}}\n是否重命名，仍由「附件重命名模式」决定。',
      error: '无法为笔记 {{note}} 解析模板：\n{{error}}',
      name: '预览'
    },
    attachmentRenameMode: {
      description: '附加文件时：',
      name: '附件重命名模式'
    },
    attachmentUnitFolderPaths: {
      description: '把下列文件夹当作一个附件。当 {{command}} 移动其中一个文件夹里的附件时，整个文件夹会跟着一起移动。\n适用于本身就是一个文件夹的附件：保存的网页连同它的文件文件夹、画稿连同它引用的图片。\n每行输入一个路径。\n{{pathSyntax}}\n若设置为空，每个附件都单独移动，也就是没有这个设置时的行为。',
      name: '附件单元文件夹'
    },
    collectAttachmentUsedByMultipleNotesMode: {
      description: '当收集的附件被多个笔记使用时：',
      name: '收集被多个笔记使用的附件模式'
    },
    collectedAttachmentFileName: {
      description: '查看可用的{{tokens}}。\n留空以保留附件当前的文件名。',
      name: '收集的附件文件名'
    },
    collectedAttachmentFolderPath: {
      description: '{{command}} 命令把附件放到哪里。以 {{relativePrefix}} 开头表示相对于笔记所在文件夹的路径。\n查看可用的{{tokens}}。\n留空则与新附件使用同一个文件夹。',
      name: '收集的附件文件夹路径'
    },
    convertImagesToJpegMode: {
      description: '哪些图片需要转换为 JPEG：',
      name: '图片转换为 JPEG 模式'
    },
    customTokens: {
      description: '要使用的自定义令牌。\n更多信息请参阅{{documentation}}。\n⚠️ 自定义令牌可以是任意 JavaScript 代码。如果编写不当，可能会导致数据丢失。使用风险自负。',
      name: '自定义令牌'
    },
    defaultImageSize: {
      description: '默认图像大小。\n可以用像素（{{pixels}}）或图像完整尺寸的百分比（{{percentage}}）指定。\n留空以使用原始图像大小。',
      name: '默认图像大小'
    },
    downloadNetworkImages: {
      description: '收集附件时，自动下载 Markdown 中引用的网络图片并保存到本地。',
      name: '下载网络图片'
    },
    duplicateNameSeparator: {
      description: '当你粘贴或拖入与现有文件同名的文件时，会在文件名中添加此分隔符。\n例如，当你拖入文件 {{existingFile}} 时，它会被重命名为 {{firstAvailableName}}、{{secondAvailableName}} 等，取第一个可用的名称。',
      name: '重复文件名分隔符'
    },
    excludeExtensionsFromMultipleNotesCheck: {
      description: '执行 {{collectCommand}} 和 {{moveCommand}} 命令时，对具有下列扩展名的附件完全跳过「多笔记检查」。适用于本来就该在多篇笔记之间共享的文件类型，这样它们会像普通附件一样被收集，而不会每次都弹窗询问。\n每行输入一个扩展名，带不带开头的点都可以。匹配不区分大小写，像 {{compoundExtension}} 这样的复合扩展名同样有效。\n「删除未使用的附件」命令有意不受此设置影响：它仍会统计每一篇引用该附件的笔记，因此共享文件绝不会被丢进回收站。若设置为空，则没有任何附件被豁免。',
      name: '从多笔记检查中排除的扩展名'
    },
    excludePathsFromAttachmentCollecting: {
      description: '执行 {{command}} 命令时，排除以下路径中的附件。\n每行输入一个路径。\n{{pathSyntax}}\n如果设置为空，则不会从附件收集中排除任何路径。',
      name: '从附件收集中排除路径'
    },
    excludePathsFromMultipleNotesCheck: {
      description: '执行 {{collectCommand}} 和 {{moveCommand}} 命令、检查附件是否被多个笔记使用时，忽略下列路径中的笔记。\n每行输入一个路径。\n{{pathSyntax}}\n若设置为空，则不会忽略任何笔记。',
      name: '从多笔记检查中排除的路径'
    },
    generatedAttachmentFileName: {
      description: '查看可用的{{tokens}}。',
      name: '生成的附件文件名'
    },
    groups: {
      advanced: '高级',
      attachmentOperations: '按操作分模板',
      collectedAttachments: '收集的附件',
      core: '核心',
      customTokens: '自定义令牌',
      images: '图片',
      moveRenames: '移动与重命名',
      path: '路径',
      specialCharacters: '特殊字符'
    },
    insertedLinkText: {
      description: '插入到非图片附件链接的显示文本。用 {{attachmentFileName}} 显示附件名称，或用 {{originalAttachmentFileName}} 显示到达时的名称。留空使用默认值。显式的别名和图片尺寸优先；链接分隔符使用全角形式。',
      name: '插入的链接文本'
    },
    jpegQuality: {
      description: '质量越低，压缩率越高。',
      name: 'JPEG 质量'
    },
    locationForNewAttachments: {
      description: '以 {{relativePrefix}} 开头表示相对于笔记所在文件夹的路径。\n查看可用的{{tokens}}。\n不推荐使用 {{dotFolder}} 这样的点文件夹，因为 Obsidian 不会跟踪它们。你可能需要使用 {{unhidePlugin}} 插件来管理它们。',
      name: '新附件位置'
    },
    manuallyRenamedAttachmentFileName: {
      description: '「{{command}}」命令给笔记中每个附件的命名模式，附件仍留在原文件夹。查看可用的{{tokens}}。\n留空则使用生成的附件文件名。',
      name: '手动重命名附件文件名'
    },
    markdownUrlFormat: {
      description: '添加附件时插入到 Markdown 中的 URL 格式。它只在插入的那一刻生效：之后笔记或附件被重命名或移动时，Obsidian 重写的链接会使用默认格式。\n查看可用的{{tokens}}。\n留空以使用默认格式。',
      name: 'Markdown URL 格式'
    },
    moveAttachmentToProperFolderUsedByMultipleNotesMode: {
      description: '当附件被多个笔记使用时：',
      name: '移动附件到合适位置时的多笔记使用模式'
    },
    networkImageDownloadTimeoutInSeconds: {
      description: '下载每张网络图片的超时时间（秒）。',
      name: '网络图片下载超时时间（秒）'
    },
    notePriorities: {
      name: '笔记优先级'
    },
    orphanAttachmentScanMode: {
      description: '{{command}} 是否也查找完全没有任何笔记归属的附件。\n扫描通常是通过拥有它的笔记找到附件文件夹的，因此笔记已被删除的文件夹（比如被一个同步客户端删除，它不会触发本插件能看到的任何事件）永远不会被访问，里面的文件会一直留着。\n要检查的文件夹必须手动指定，因为附件文件夹设置是一个无法反向求解的模板：并不存在某个固定位置，能让本插件自己推算出附件都在哪。\n{{modes}}\n仅对整个仓库的命令生效。未经确认对话框先行列出，任何东西都不会被删除。',
      name: '查找没有笔记归属的附件'
    },
    orphanAttachmentScanPaths: {
      description: '上面那一遍扫描要查看的文件夹。\n每行输入一个路径。\n{{pathSyntax}}\n若设置为空，则不检查任何内容，这遍扫描什么也不做。',
      name: '要查看的路径'
    },
    otherPluginIdsForAttachmentRename: {
      description: '上面的模式所适用的插件。按名称选择；只能选择当前已安装的插件。\n被禁用或卸载的插件会以 id 形式保留在列表中，重新启用后无需再改动这里。',
      name: '插件'
    },
    pages: {
      advanced: {
        description: '链接格式、显示文本，以及操作超时时间。'
      },
      attachmentOperations: {
        description: '为每种操作单独设置文件夹和文件名：粘贴、拖入、收集、笔记重命名，以及重命名命令。模板留空表示使用核心中的默认值。'
      },
      collectedAttachments: {
        description: '附件如何汇集到笔记的文件夹，包括网络图片和共享附件。'
      },
      customTokens: {
        description: '你自定义的 JavaScript 令牌，可在路径和文件名模板中使用。'
      },
      images: {
        description: '图片的默认尺寸、JPEG 转换和元数据处理。'
      },
      moveRenames: {
        description: '笔记重命名或移动时，附件如何跟随。'
      },
      path: {
        description: '插件作用于哪些笔记和文件夹，以及哪些扩展名算作附件。'
      },
      specialCharacters: {
        description: '从生成的名称中剔除的字符，以及替换它们的字符串。'
      }
    },
    pathEntrySyntax: {
      escape: '要按字面使用 *、? 或 [，请在其前面加反斜杠。',
      glob: '是通配符：* 匹配名称内的字符，** 跨文件夹，? 匹配一个字符，[abc] 匹配集合中的一个。不含 / 的通配符匹配任意层级的文件或文件夹名，含 / 的通配符从仓库根目录开始匹配，结尾的 / 只匹配文件夹。',
      intro: '每行可以是一个普通路径、一个通配符或一个正则表达式。匹配不区分大小写。',
      plainPath: '是普通路径：从仓库根目录开始匹配该路径及其内部的所有内容。',
      regularExpression: '是正则表达式，针对完整路径进行测试，其标志会被遵循。'
    },
    renameAttachmentsCreatedByOtherPluginsMode: {
      description: '是否将附件文件夹和文件名设置应用于其他插件创建的附件。\n有些插件不询问 Obsidian 附件应放在何处，直接以自己的命名把附件写入仓库中。启用此项后，这类文件一出现就会被移动并重命名。\n仅处理在打开笔记时创建、并且被笔记链接的文件：没有任何笔记链接的文件是其他插件自用的数据，会留在写入的位置。来自同步或仓库导入的文件绝不会被处理。\n{{modes}}\n创建文件的插件根据写入操作的调用栈来识别，这只是尽力而为：由 Obsidian 本身、同步客户端或延迟写入的插件写入的文件，无法识别出插件。这类文件视为不在下方列表中。',
      name: '重命名其他插件创建的附件'
    },
    renameAttachmentsToLowerCase: '将附件重命名为小写',
    renamedAttachmentFileName: {
      description: '查看可用的{{tokens}}。\n留空以保留附件当前的文件名。',
      name: '重命名的附件文件名'
    },
    resetToSampleCustomTokens: {
      message: '确定要将自定义令牌重置为示例自定义令牌吗？你的更改将会丢失。',
      title: '重置为示例自定义令牌'
    },
    screenshotFilePaths: {
      description: '仅在「保留非截图的粘贴图片文件名」开启时使用。有些截图工具会把截图以文件形式复制到剪贴板，例如开启了「将图片复制为文件」的 PixPin，或 Windows 的截图工具。位于这些路径上的粘贴图片文件会被当作粘贴的图片；粘贴前不到一分钟写入的任何图片文件也算。\n每行输入一个路径。\n可以使用文件夹路径，也可以使用{{regularExpression}}。\n文件夹路径是你电脑上的完整路径，不是仓库内的路径；在 macOS 和 Linux 上，结尾的斜杠要去掉。正则表达式针对文件的完整路径测试，不区分大小写。\n拖入的图片永远不算粘贴的图片，无论它的路径是什么。',
      name: '截图文件路径'
    },
    shouldCollectAttachmentsAutomatically: {
      description: '每次笔记发生变化时都收集该笔记的附件，效果等同于对它执行「收集当前笔记中的附件」。这会在每次保存笔记时不经询问地移动文件，因此默认关闭。',
      name: '自动收集附件'
    },
    shouldCommitBulkOperations: {
      description: '启用后，如果仓库位于 git 仓库中，「收集附件」「删除未使用的附件」「将附件移动到合适的位置」和「清理原始附件名称」的每次运行都会单独记为一个提交，因此可以用「撤销批量操作」或 git revert 撤销。运行前未提交的改动会先单独提交一次。仅桌面端可用。',
      name: '把批量操作提交到 git'
    },
    shouldConvertPastedImagesToJpeg: {
      description: '是否将粘贴的图片转换为 JPEG。仅当 PNG 图像内容直接从剪贴板粘贴时适用。通常用于粘贴屏幕截图。',
      name: '是否将粘贴的图片转换为 JPEG'
    },
    shouldDeduplicateIdenticalAttachments: {
      description: '当附件被收集、移动到合适的位置，或在其他插件创建后被重命名时，如果目标位置已有一个内容完全相同的文件，就只保留那一个：所有指向新来附件的链接都会改指向它，新来的附件则移入回收站。目标位置内容不同时仍会加上重名后缀。',
      name: '去重内容相同的附件'
    },
    shouldFollowObsidianAttachmentLocation: {
      description: '启用后，新附件会进入 Obsidian 自己「文件与链接 > 新附件的默认位置」所指定的地方，下方的「新附件位置」不生效。文件名相关设置仍然适用。',
      name: '跟随 Obsidian 的附件位置'
    },
    shouldKeepNamesOfPastedNonScreenshotFiles: {
      description: '启用后，「仅粘贴的图片」会保留粘贴图片文件的名称，除非它看起来像截图：粘贴前不到一分钟写入，或匹配「截图文件路径」。如果你会在文件管理器中复制真实图片文件并希望保留原名，请打开它。关闭时，无论用哪个截图工具复制，每张粘贴的图片都会被重命名。',
      name: '保留非截图的粘贴图片文件名'
    },
    shouldPreserveImageMetadata: {
      description: '启用后，转换后的图片会把原图的 EXIF、GPS、XMP 和 ICC 配置数据带入 JPEG。仅在原图本身就是 JPEG 时有效，其他格式不会以可复制的方式保存这些数据。\n如果你依赖照片的地理位置（例如在地图上标出它们），请打开它。如果你会分享自己的仓库，请保持关闭，因为同样的数据还带着相机序列号以及拍摄的时间和地点。\n方向总是会被重置，因为转换时像素已经旋转过了。',
      name: '保留图片元数据'
    },
    shouldRenameCollectedAttachments: {
      description: '如果启用，通过 {{command}} 命令处理的附件将根据 {{setting}} 设置重命名。',
      name: '是否重命名收集的附件'
    },
    shouldSkipCollectingAttachmentsReferencedByRawPath: {
      description: '收集附件时，还会扫描每篇笔记的原始文本，查找该附件的路径或文件名。如果另一篇笔记以 Obsidian 不索引的格式引用它（例如通过其他插件的自定义语法或原始 HTML），该附件会被视为仍在使用，保持不动。这能避免丢失被非标准语法引用的附件，代价是收集变慢。',
      name: '跳过被原始路径引用的附件收集'
    },
    shouldWarnWhenOriginalAttachmentNameIsUnknown: {
      description: '{{originalNameToken}} 是附件到达时的名称，会跨本插件所见的所有重命名保留下来。当它未知时——文件早于记录、在 Obsidian 之外被重命名过，或由其他设备同步而来——会改用当前名称，并在每次操作时警告一次。想用当前名称的模板请使用 {{currentNameToken}}，它不会警告。',
      name: '原始附件名称未知时警告'
    },
    sidecarExtensions: {
      description: '伴随文件的扩展名，每行一个（带不带开头的点都可以）。例如 document.html.p7s 会跟随 document.html，video.srt 会跟随唯一的 video.mkv。主文件缺失或存在歧义时，伴随文件保留自己的名称。清空列表可关闭配对，用重置按钮可恢复默认扩展名。',
      name: '伴随文件扩展名',
      resetToDefault: '恢复默认扩展名'
    },
    specialCharacters: {
      description: '附件文件夹和文件名中要替换或删除的特殊字符。\n留空以保留特殊字符。',
      name: '特殊字符'
    },
    specialCharactersReplacement: {
      description: '附件文件夹和文件名中用于替换特殊字符的字符串。\n留空以删除特殊字符。',
      name: '特殊字符替换'
    },
    timeoutInSeconds: {
      description: '所有操作的超时时间（秒）。\n如果设置为 {{zero}}，则禁用操作执行超时。',
      name: '超时时间（秒）'
    }
  },
  promptWithPreviewModal: {
    fileNameTitle: '重命名附件文件',
    folderTitle: '选择附件文件夹',
    previewModal: {
      title: '预览附件文件 \'{{fullFileName}}\''
    },
    title: '为提示令牌提供一个值'
  },
  regularExpression: '/正则表达式/',
  releaseNotes: {
    versionMismatch: {
      message: '你的设置文件 {{settingsFile}} 版本为 {{storedVersion}}，比当前插件版本 {{pluginVersion}} 更新。插件可能无法正常工作。请把插件更新到最新版本，或确认设置是否正确。',
      title: '{{pluginName}} 版本不匹配'
    },
    versions: {
      '10.0.0': '令牌的格式已更改，请相应更新你的令牌。更多信息请参阅{{documentation}}。',
      '11.0.0': '读取附件内容的自定义令牌需要更新。同步的 {{oldProperty}} 属性已被惰性的 {{newMethod}} 方法取代。迁移细节请参阅{{documentation}}。'
    }
  },
  renameAttachments: {
    done: '已重命名 \'{{noteFilePath}}\' 的 {{renamedCount}} 个附件。',
    doneWithSkipped: '已重命名 \'{{noteFilePath}}\' 的 {{renamedCount}} 个附件。跳过了 {{skippedCount}} 个：与其他笔记共享、位于附件单元文件夹内、属于伴随文件，或已被忽略。控制台会逐一列出。',
    progressBar: {
      message: '正在重命名附件 {{iterationString}} - \'{{attachmentFilePath}}\'。',
      title: '正在重命名附件…'
    }
  },
  settingsMigrationModal: {
    currentValue: '当前：{{value}}',
    disabled: '已禁用',
    emptyList: '（空）',
    enabled: '已启用',
    explanation: '{{sourcePluginName}} 过去自己收集附件，现在不再这样做。它把当时持有的设置提出来，以便本仓库保持原来的行为。\n\n每一行都显示本插件当前的值和建议的值。可以修改建议值，也可以把某一行重置为保留当前值。在你按下「确定」之前，什么都不会写入。',
    resetTooltip: '重置为当前值，保持此设置不变',
    title: '{{sourcePluginName}} 建议的设置'
  }
};
