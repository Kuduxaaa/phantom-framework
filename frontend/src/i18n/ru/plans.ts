/**
 * Russian: the Plans page, a read-only view of operation plans.
 */

import type { PlansMessages } from '../en/plans'

const plans: PlansMessages = {
  title:   'Планы',
  hint:    'Что операция собиралась сделать, что может сделать сейчас и что доказала. Планы пишут агенты; эта страница их только читает.',
  empty:   'Планов пока нет',
  emptyHint: 'План появится здесь, когда агент зафиксирует его: из плейбука или из статических стоков.',
  unnamed: 'План №{id}',
  target:  'Цель №{id}',
  revision: 'ревизия {n}',
  objectives: 'выполнено {done} из {total}',
  state: {
    empty:  'Пусто',
    won:    'Цель достигнута',
    done:   'Завершён',
    active: 'Выполняется',
    ready:  'Готов продолжать',
    stuck:  'Застрял',
  },
  facts: {
    objectives: 'Задачи',
    completed:  'Выполнено',
    proven:     'доказано: {n}',
    active:     'В работе',
    ready:      'Готово сейчас',
    blocked:    'Заблокировано',
    severity:   'Худшая критичность',
    none:       'Пока нет',
  },
  ready: {
    title:    'Готово сейчас',
    hint:     'Задачи, у которых выполнены предпосылки; их отправят следующими.',
    none:     'Ничего не готово.',
    inputs:   'опирается на {count} факт | опирается на {count} факта | опирается на {count} фактов',
    produces: 'записывает {list}',
  },
  graph: {
    title: 'Задачи',
    needs: 'после {list}',
  },
  status: {
    pending:   'Ожидает',
    blocked:   'Заблокирована',
    active:    'В работе',
    completed: 'Выполнена',
    cancelled: 'Отменена',
  },
  outcome: {
    finding:         'Находка',
    'no-finding':    'Находки нет',
    'objective-met': 'Задача выполнена',
  },
  paths: {
    title:    'Пути атаки',
    hint:     'Находки, которые опираются друг на друга, одной цепочкой.',
    none:     'Цепочки пока нет: ни одна находка не опирается на другую.',
    steps:    '{count} шаг | {count} шага | {count} шагов',
    via:      'через {list}',
    reach:    'Самый глубокий путь идёт от {first} до {last}.',
    complete: 'Это полная цепочка: от входа до воздействия.',
    partial:  'Это ещё не полная цепочка.',
  },
}

export default plans
